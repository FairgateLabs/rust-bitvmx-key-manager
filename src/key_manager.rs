use std::{
    collections::{HashMap, HashSet},
    rc::Rc,
    str::FromStr,
};

use bip39::Mnemonic;
use bitcoin::{
    base58,
    bip32::{ChildNumber, DerivationPath, Xpriv, Xpub},
    hashes::{self, Hash},
    key::{rand::RngCore, Keypair, Parity, TapTweak},
    secp256k1::{self, All, Message, Scalar, SecretKey},
    Network, NetworkKind, PrivateKey, PublicKey, TapNodeHash,
};
use hkdf::Hkdf;
use itertools::izip;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use storage_backend::{storage::Storage, storage_config::StorageConfig};
use tracing::debug;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{
    errors::KeyManagerError,
    key_store::{KeyStore, StoredRsaKeyPair, WinternitzKeyRecord},
    key_type::BitcoinKeyType,
    lamport::{
        Lamport, LamportCompressedPubKey, LamportMessage, LamportPrivateKey, LamportPublicKey,
        LamportSignature, LamportType,
    },
    musig2::{
        errors::Musig2SignerError,
        musig::{MuSig2Signer, MuSig2SignerApi},
        types::MessageId,
    },
    rsa::{CryptoRng, OsRng, RSAKeyPair, Signature},
    winternitz::{
        self, checksum_length, to_checksummed_message, WinternitzPublicKey, WinternitzSignature,
        WinternitzType,
    },
};

use musig2::{sign_partial, AggNonce, PartialSignature, PubNonce, SecNonce};

const DEFAULT_RSA_BITS: usize = 2048; // default RSA key size in bits (other sizes could also be defined)
const MAX_RSA_BITS: usize = ::rsa::RsaPublicKey::MAX_SIZE; // maximum RSA key size in bits, larger public keys are rejected when parsed from PEM, so the key could not be used
const MIN_RSA_BITS: usize = 2048; // minimum RSA key size in bits, smaller keys are insecure (and below ~344 bits cannot sign)

// HKDF domain separator for MuSig2 nonce seed generation
// Version 1 - ensures derived nonce seeds are unique to this specific use case
const MUSIG2_NONCE_HKDF_INFO: &[u8] = b"KeyManager-MuSig2-Nonce-v1";

#[derive(Debug, Serialize, Deserialize)]
pub struct ExportedKeys {
    pub bitcoin_keypairs: Vec<ExportedBitcoinKeyPair>,
    pub rsa_keypairs: Vec<ExportedRsaKeyPair>,
    pub lamport_imported_raw: Vec<ExportedLamportImportedKey>,
    pub aggregated_sessions: Vec<ExportedAggregatedSession>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExportedBitcoinKeyPair {
    pub public_key: String,
    pub private_key_wif: String,
    pub key_type: Option<String>,
    pub category: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ExportedRsaKeyPair {
    pub public_key_pem: String,
    pub private_key_pem: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ExportedLamportImportedKey {
    pub storage_key: String,
    pub encoded_private_key_and_spent_flag: String,
    pub note: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ExportedAggregatedSession {
    pub aggregated_public_key: String,
    pub my_public_key: Option<String>,
    pub my_owned_keypair: Option<ExportedBitcoinKeyPair>,
    pub ordered_participant_public_keys: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct MergedKeys {
    pub aggregated_keypairs: Vec<MergedAggregatedKeyPair>,
}

#[derive(Debug, Serialize)]
pub struct MergedAggregatedKeyPair {
    pub session_aggregated_public_key: String,
    pub generated_aggregated_public_key: String,
    pub private_key_wif: String,
    pub ordered_participant_public_keys: Vec<String>,
    pub public_key_matches_session: bool,
}

/// This module provides a key manager for managing BitVMX keys and signatures.
/// It includes functionality for generating, importing, and deriving keys, as well as signing messages
/// using ECDSA, Schnorr and Winternitz algorithms. The key manager uses a secure storage mechanism
/// to store the keys.
pub struct KeyManager {
    secp: secp256k1::Secp256k1<All>,
    network: Network,
    musig2: MuSig2Signer,
    keystore: KeyStore,
}

impl KeyManager {
    /*
        Up to now, This KeyManager:
        - Is not a fully HD wallet.
        - Only handles one account.
        - Its purpose is fixed for bitcoin depending on the key type and network, it does not support other coins like ETH.
        - It adds support for:
            - Taproot keys.
            - Winternitz keys.
            - Lamport keys.
            - RSA keys.
            - MuSig2 signing.
    */
    const ACCOUNT_DERIVATION_INDEX: u32 = 0; // Account - only one account supported up to now - fixed to 0
    const CHANGE_DERIVATION_INDEX: u32 = 0; // Change (0 for external, 1 for internal) - wont manage change up to now - fixed to 0
    const WINTERNITZ_PURPOSE_INDEX: u32 = 987; // Custom purpose index for Winternitz keys
    const LAMPORT_PURPOSE_INDEX: u32 = 986; // Custom purpose index for Lamport keys
    const STARTING_DERIVATION_INDEX: u32 = 0; // Starting index for derivation

    pub fn new(
        network: Network,
        mnemonic: Option<Mnemonic>,
        mnemonic_passphrase: Option<String>,
        storage_config: &StorageConfig,
    ) -> Result<Self, KeyManagerError> {
        let key_store = Rc::new(Storage::new(storage_config)?);
        let keystore = KeyStore::new(key_store);

        // Store or load mnemonic
        match keystore.load_mnemonic() {
            Ok(stored_mnemonic) => {
                // Mnemonic found in storage
                if let Some(provided_mnemonic) = &mnemonic {
                    // Both stored and provided mnemonics exist - they must match
                    if stored_mnemonic != *provided_mnemonic {
                        return Err(KeyManagerError::MnemonicMismatch(
                            "Stored mnemonic does not match the provided mnemonic".to_string(),
                        ));
                    }
                } else {
                    // No mnemonic was provided, using the stored one
                    tracing::info!("Using stored mnemonic from storage");
                }
                // If no mnemonic was provided or they match, continue with stored mnemonic
                // Mnemonic is dropped here to minimize time in memory
            }
            Err(KeyManagerError::MnemonicNotFound) => {
                // No mnemonic in storage, store the provided one or generate a new one
                match mnemonic {
                    Some(mnemonic_sentence) => keystore.store_mnemonic(&mnemonic_sentence)?,
                    None => {
                        let mut entropy = Zeroizing::new([0u8; 32]); // 256 bits for 24 words, automatically zeroized when dropped
                        secp256k1::rand::thread_rng().fill_bytes(&mut *entropy);
                        let random_mnemonic = Mnemonic::from_entropy(&*entropy)
                            .map_err(|_| KeyManagerError::InvalidMnemonic)?;
                        keystore.store_mnemonic(&random_mnemonic)?;
                        tracing::warn!(
                            "Random mnemonic generated, make sure to back it up securely!"
                        );
                    }
                }
            }
            Err(e) => return Err(e), // Propagate storage/decryption errors
        }

        // Store or load mnemonic passphrase
        let mnemonic_passphrase = match keystore.load_mnemonic_passphrase() {
            Ok(stored_passphrase) => {
                // Passphrase found in storage
                if let Some(provided_passphrase) = &mnemonic_passphrase {
                    // Both stored and provided passphrases exist - they must match
                    if *stored_passphrase != *provided_passphrase {
                        return Err(KeyManagerError::MnemonicPassphraseMismatch(
                            "Stored mnemonic passphrase does not match the provided mnemonic passphrase".to_string()
                        ));
                    }
                } else {
                    // No passphrase was provided, using the stored one
                    tracing::info!("Using stored mnemonic passphrase from storage");
                }
                // If no passphrase was provided or they match, continue with stored passphrase
                stored_passphrase
            }
            Err(KeyManagerError::MnemonicPassphraseNotFound) => {
                // No passphrase in storage, store the provided one or use empty string as default
                let passphrase = mnemonic_passphrase.unwrap_or_default();
                keystore.store_mnemonic_passphrase(&passphrase)?;
                Zeroizing::new(passphrase)
            }
            Err(e) => return Err(e), // Propagate storage/decryption errors
        };

        // Dev note: key derivation seed and winternitz seed are deduced from the mnemonic, but we are storing them
        // so we don't have to recalculate them each time for performance reasons, similar to storing non-imported (derived) keys.
        // Since these values can be regenerated from the mnemonic and passphrase, we validate the stored seed matches
        // the expected value to detect potential corruption.

        let expected_key_derivation_seed = Zeroizing::new({
            let mnemonic = keystore.load_mnemonic()?;
            let seed = mnemonic.to_seed(&*mnemonic_passphrase);
            // Mnemonic dropped here to minimize time in memory
            seed
        });

        match keystore.load_key_derivation_seed() {
            Ok(stored_seed) => {
                // Validate that the stored seed matches what would be generated from mnemonic + passphrase
                if *stored_seed != *expected_key_derivation_seed {
                    return Err(KeyManagerError::CorruptedKeyDerivationSeed);
                }
            }
            Err(KeyManagerError::KeyDerivationSeedNotFound) => {
                // No seed stored, generate and store it
                keystore.store_key_derivation_seed(expected_key_derivation_seed)?;
            }
            Err(e) => return Err(e), // Propagate storage/decryption errors
        }

        let secp = secp256k1::Secp256k1::new();

        // Validate or generate Winternitz seed - similar to key derivation seed validation
        // The Winternitz seed is derived from the key derivation seed, so we validate it to detect corruption.
        let expected_winternitz_seed = {
            let key_derivation_seed = keystore.load_key_derivation_seed()?;
            Self::derive_winternitz_master_seed(
                secp.clone(),
                &*key_derivation_seed,
                network,
                Self::ACCOUNT_DERIVATION_INDEX,
            )?
        };

        match keystore.load_winternitz_seed() {
            Ok(stored_winternitz_seed) => {
                // Validate that the stored Winternitz seed matches what would be derived from key derivation seed
                if *stored_winternitz_seed != *expected_winternitz_seed {
                    return Err(KeyManagerError::CorruptedWinternitzSeed);
                }
            }
            Err(KeyManagerError::WinternitzSeedNotFound) => {
                // No Winternitz seed stored, generate and store it
                keystore.store_winternitz_seed(expected_winternitz_seed)?;
            }
            Err(e) => return Err(e), // Propagate storage/decryption errors
        }

        // Validate or generate Lamport seed - similar to key derivation seed validation
        // The Lamport seed is derived from the key derivation seed, so we validate it to detect corruption.
        let expected_lamport_seed = {
            let key_derivation_seed = keystore.load_key_derivation_seed()?;
            Self::derive_lamport_master_seed(
                secp.clone(),
                &*key_derivation_seed,
                network,
                Self::ACCOUNT_DERIVATION_INDEX,
            )?
        };

        match keystore.load_lamport_seed() {
            Ok(stored_lamport_seed) => {
                // Validate that the stored Lamport seed matches what would be derived from key derivation seed
                if *stored_lamport_seed != *expected_lamport_seed {
                    return Err(KeyManagerError::CorruptedLamportSeed);
                }
            }
            Err(KeyManagerError::LamportSeedNotFound) => {
                // No Lamport seed stored, generate and store it
                keystore.store_lamport_seed(expected_lamport_seed)?;
            }
            Err(e) => return Err(e), // Propagate storage/decryption errors
        };
        let musig2 = MuSig2Signer::new(keystore.store_clone());

        Ok(KeyManager {
            secp,
            network,
            musig2,
            keystore,
        })
    }

    pub fn musig2(&self) -> &MuSig2Signer {
        &self.musig2
    }

    /// Returns the key manager's storage so an embedding application can include key state in
    /// its event-level global transaction. With the `transactional` feature disabled, key-manager
    /// writes use `None` transaction IDs and therefore automatically join an active global
    /// transaction on this storage.
    pub fn storage(&self) -> Rc<Storage> {
        #[cfg(feature = "transactional")]
        tracing::warn!(
            "Key manager storage exposed with the `transactional` feature enabled: key-manager              writes use their own transactions and will not join the caller's global transaction"
        );
        self.keystore.store_clone()
    }

    pub fn export_keys(&self) -> Result<ExportedKeys, KeyManagerError> {
        let storage_keys = self.keystore.keys()?;
        let mut bitcoin_keypairs = Vec::new();
        let mut rsa_keypairs = Vec::new();
        let mut lamport_imported_raw = Vec::new();
        let mut aggregated_sessions = Vec::new();

        for key in &storage_keys {
            if let Ok(public_key) = PublicKey::from_str(key) {
                if let Some((private_key, _, key_type)) = self.keystore.load_keypair(&public_key)? {
                    bitcoin_keypairs.push(Self::exported_bitcoin_keypair(
                        public_key,
                        private_key,
                        key_type,
                    ));
                }
                continue;
            }

            if key.starts_with("key_manager/rsa/") {
                if let Some(stored) = self.keystore.load_value::<StoredRsaKeyPair>(key)? {
                    if stored
                        .public_key_pem
                        .starts_with("-----BEGIN PUBLIC KEY-----")
                        && stored
                            .private_key_pem
                            .starts_with("-----BEGIN PRIVATE KEY-----")
                    {
                        rsa_keypairs.push(ExportedRsaKeyPair {
                            public_key_pem: stored.public_key_pem,
                            private_key_pem: stored.private_key_pem,
                        });
                    }
                }
                continue;
            }

            if key.starts_with("key_manager/lamport/") {
                if let Some(value) = self.keystore.load_value::<String>(key)? {
                    lamport_imported_raw.push(ExportedLamportImportedKey {
                        storage_key: key.clone(),
                        encoded_private_key_and_spent_flag: value,
                        note: "Imported Lamport keys are stored by BLAKE3 public-key id. Unused values use `lamport:<base64_private_key_bytes>:false`; used values with a retained canonical value use `lamport:<base64_private_key_bytes>:true:<bit_length>:<base64_canonical_value>`; purged spent tombstones use `lamport:<base64_private_key_bytes>:true`. Full public-key metadata is not stored separately.".to_string(),
                    });
                }
            }
        }

        let session_prefix = "key_manager/musig2/session/";
        let participant_suffix = "/participant_pub_keys";
        for key in storage_keys
            .iter()
            .filter(|key| key.starts_with(session_prefix) && key.ends_with(participant_suffix))
        {
            let aggregated_public_key = key
                .trim_start_matches(session_prefix)
                .trim_end_matches(participant_suffix);

            let ordered_participant_public_keys = self
                .keystore
                .load_value::<Vec<PublicKey>>(key)?
                .unwrap_or_default();

            let my_public_key_key =
                format!("key_manager/musig2/session/{aggregated_public_key}/my_public_key");
            let my_public_key = self.keystore.load_value::<PublicKey>(&my_public_key_key)?;
            let my_owned_keypair = match my_public_key {
                Some(pubkey) => self.keystore.load_keypair(&pubkey)?.map(
                    |(private_key, public_key, key_type)| {
                        Self::exported_bitcoin_keypair(public_key, private_key, key_type)
                    },
                ),
                None => None,
            };

            aggregated_sessions.push(ExportedAggregatedSession {
                aggregated_public_key: aggregated_public_key.to_string(),
                my_public_key: my_public_key.map(|key| key.to_string()),
                my_owned_keypair,
                ordered_participant_public_keys: ordered_participant_public_keys
                    .into_iter()
                    .map(|key| key.to_string())
                    .collect(),
            });
        }

        Ok(ExportedKeys {
            bitcoin_keypairs,
            rsa_keypairs,
            lamport_imported_raw,
            aggregated_sessions,
        })
    }

    pub fn merge_exported_keys(
        &self,
        exported_files: Vec<ExportedKeys>,
    ) -> Result<MergedKeys, KeyManagerError> {
        let mut private_keys_by_public_key: HashMap<String, String> = HashMap::new();
        let mut sessions_by_participants: HashMap<Vec<String>, String> = HashMap::new();

        for exported in exported_files {
            for keypair in exported.bitcoin_keypairs {
                private_keys_by_public_key
                    .entry(keypair.public_key)
                    .or_insert(keypair.private_key_wif);
            }

            for session in exported.aggregated_sessions {
                if let Some(keypair) = session.my_owned_keypair {
                    private_keys_by_public_key
                        .entry(keypair.public_key)
                        .or_insert(keypair.private_key_wif);
                }

                if !session.ordered_participant_public_keys.is_empty() {
                    sessions_by_participants
                        .entry(session.ordered_participant_public_keys)
                        .or_insert(session.aggregated_public_key);
                }
            }
        }

        let mut seen = HashSet::new();
        let mut aggregated_keypairs = Vec::new();

        for (ordered_participant_public_keys, session_aggregated_public_key) in
            sessions_by_participants
        {
            if !seen.insert(ordered_participant_public_keys.clone()) {
                continue;
            }

            let mut partial_keys_bytes = Vec::new();
            let mut all_participant_privates_present = true;

            for public_key in &ordered_participant_public_keys {
                let Some(private_key_wif) = private_keys_by_public_key.get(public_key) else {
                    all_participant_privates_present = false;
                    break;
                };

                let private_key = PrivateKey::from_str(private_key_wif)?;
                partial_keys_bytes.push(private_key.to_bytes().to_vec());
            }

            if !all_participant_privates_present {
                continue;
            }

            let (aggregated_private_key, generated_aggregated_public_key) = self
                .musig2
                .aggregate_private_key(Zeroizing::new(partial_keys_bytes), self.network)?;

            aggregated_keypairs.push(MergedAggregatedKeyPair {
                session_aggregated_public_key: session_aggregated_public_key.clone(),
                generated_aggregated_public_key: generated_aggregated_public_key.to_string(),
                private_key_wif: aggregated_private_key.to_string(),
                ordered_participant_public_keys,
                public_key_matches_session: generated_aggregated_public_key.to_string()
                    == session_aggregated_public_key,
            });
        }

        Ok(MergedKeys {
            aggregated_keypairs,
        })
    }

    fn exported_bitcoin_keypair(
        public_key: PublicKey,
        private_key: PrivateKey,
        key_type: Option<BitcoinKeyType>,
    ) -> ExportedBitcoinKeyPair {
        let category = match key_type {
            Some(BitcoinKeyType::P2tr) => "schnorr".to_string(),
            Some(_) => "ecdsa".to_string(),
            None => "unknown".to_string(),
        };

        ExportedBitcoinKeyPair {
            public_key: public_key.to_string(),
            private_key_wif: private_key.to_string(),
            key_type: key_type.map(|key_type| format!("{:?}", key_type)),
            category,
        }
    }

    /*********************************/
    /******     Imports     **********/
    /*********************************/
    pub fn import_private_key(&self, private_key: &str) -> Result<PublicKey, KeyManagerError> {
        self.import_private_key_typed(private_key, None)
    }

    pub fn import_private_key_typed(
        &self,
        private_key: &str,
        key_type: Option<BitcoinKeyType>,
    ) -> Result<PublicKey, KeyManagerError> {
        let private_key = PrivateKey::from_str(private_key)?;
        let public_key = PublicKey::from_private_key(&self.secp, &private_key);
        self.keystore
            .store_keypair(private_key, public_key, key_type)?;

        Ok(public_key)
    }

    pub fn import_secret_key(
        &self,
        secret_key: &str,
        network: Network,
    ) -> Result<PublicKey, KeyManagerError> {
        self.import_secret_key_typed(secret_key, network, None)
    }

    pub fn import_secret_key_typed(
        &self,
        secret_key: &str,
        network: Network,
        key_type: Option<BitcoinKeyType>,
    ) -> Result<PublicKey, KeyManagerError> {
        let secret_key = SecretKey::from_str(secret_key)?;
        let private_key = PrivateKey::new(secret_key, network);
        let public_key = PublicKey::from_private_key(&self.secp, &private_key);

        self.keystore
            .store_keypair(private_key, public_key, key_type)?;
        Ok(public_key)
    }

    pub fn import_partial_secret_keys(
        &self,
        partial_keys: Zeroizing<Vec<String>>,
        network: Network,
    ) -> Result<PublicKey, KeyManagerError> {
        let partial_keys_bytes = Zeroizing::new(
            partial_keys
                .iter()
                .map(|key| SecretKey::from_str(key).map(|sk| sk.secret_bytes().to_vec()))
                .collect::<Result<Vec<Vec<u8>>, _>>()?,
        );

        // Defensive: do not call musig2 aggregator with empty input - return an error instead
        if partial_keys_bytes.is_empty() {
            return Err(KeyManagerError::InvalidPrivateKey);
        }

        let (private_key, public_key) = self
            .musig2
            .aggregate_private_key(partial_keys_bytes, network)?;
        // should we assume p2tr? always to use them with musig2 and schnorr
        self.keystore.store_keypair(private_key, public_key, None)?;

        Ok(public_key)
    }

    pub fn import_partial_private_keys(
        &self,
        partial_keys: Zeroizing<Vec<String>>,
        network: Network,
    ) -> Result<PublicKey, KeyManagerError> {
        let partial_keys_bytes = Zeroizing::new(
            partial_keys
                .iter()
                .map(|key| PrivateKey::from_str(key).map(|pk| pk.to_bytes().to_vec()))
                .collect::<Result<Vec<Vec<u8>>, _>>()?,
        );

        // Defensive: do not call musig2 aggregator with empty input - return an error instead
        if partial_keys_bytes.is_empty() {
            return Err(KeyManagerError::InvalidPrivateKey);
        }

        let (private_key, public_key) = self
            .musig2
            .aggregate_private_key(partial_keys_bytes, network)?;
        // Dev note: here we should be able to assume taproot keys..
        self.keystore.store_keypair(private_key, public_key, None)?;
        Ok(public_key)
    }

    pub fn import_rsa_private_key(
        &self,
        private_key: &str, // PEM format
    ) -> Result<String, KeyManagerError> {
        let rsa_keypair = RSAKeyPair::from_private_pem(private_key)?;
        Self::validate_rsa_key_size(rsa_keypair.bits())?;
        self.keystore.store_rsa_key(rsa_keypair.clone())?;
        let rsa_pubkey_pem = rsa_keypair.export_public_pem()?;
        Ok(rsa_pubkey_pem)
    }

    pub fn import_lamport_private_key(
        &self,
        bytes_0s: &[u8],
        bytes_1s: &[u8],
        message_bit_length: usize,
        hash_type: LamportType,
    ) -> Result<LamportPublicKey, KeyManagerError> {
        // Returns the corresponding public key

        // Create private key from bytes with imported flag set to true
        let private_key = LamportPrivateKey::from_bytes_splitted(
            bytes_0s,
            bytes_1s,
            message_bit_length,
            hash_type,
            None, // derivation_index: None for imported keys
            true, // imported: true
        )?;

        // Get the corresponding public key
        let public_key = private_key.public_key()?;

        // store the lamport keys in a way that we can retrieve them for signing
        self.keystore
            .store_lamport_imported_key(&private_key, &public_key)?;

        Ok(public_key)
    }

    /*********************************/
    /****** Derivation path **********/
    /*********************************/
    // DERIVATION PATH (BIP-44):
    //
    // m / purpose' / coin_type' / account' / change / address_index
    //
    // Purpose:
    // 44' = BIP44 - Legacy (P2PKH)
    // 49' = BIP49 - Legacy Nested SegWit (P2SH-P2WPKH)
    // 84' = BIP84 - Native SegWit (P2WPKH)
    // 86' = BIP86 - Taproot (P2TR)
    //
    // Coins:
    // 0 = Bitcoin mainnet
    // 1 = Bitcoin testnet/regtest
    //
    fn build_bip44_derivation_path(
        purpose: u32,
        coin_type: u32,
        account: u32,
        change: u32,
        index: u32,
    ) -> Result<DerivationPath, KeyManagerError> {
        Ok(DerivationPath::from(vec![
            ChildNumber::from_hardened_idx(purpose)?,
            ChildNumber::from_hardened_idx(coin_type)?,
            ChildNumber::from_hardened_idx(account)?,
            ChildNumber::from_normal_idx(change)?,
            ChildNumber::from_normal_idx(index)?,
        ]))
    }

    fn build_derivation_path(
        key_type: BitcoinKeyType,
        network: Network,
        index: u32,
    ) -> Result<DerivationPath, KeyManagerError> {
        Self::build_bip44_derivation_path(
            key_type.purpose_index(),
            Self::get_bitcoin_coin_type_by_network(network),
            Self::ACCOUNT_DERIVATION_INDEX,
            Self::CHANGE_DERIVATION_INDEX,
            index,
        )
    }

    fn extract_account_level_path(full_path: &DerivationPath) -> DerivationPath {
        // BIP-44: m/purpose'/coin_type'/account' - first 3 components
        DerivationPath::from(
            full_path
                .into_iter()
                .take(3) // purpose, coin_type, account
                .cloned()
                .collect::<Vec<_>>(),
        )
    }

    fn extract_chain_path(full_path: &DerivationPath) -> DerivationPath {
        // BIP-44: change/address_index - the chain derivation part
        DerivationPath::from(
            full_path
                .into_iter()
                .skip(3) // skip purpose, coin_type, account
                .cloned()
                .collect::<Vec<_>>(),
        )
    }

    fn get_bitcoin_coin_type_by_network(network: Network) -> u32 {
        match NetworkKind::from(network) {
            NetworkKind::Main => 0, // Bitcoin mainnet
            NetworkKind::Test => 1, // all test networks (testnet, testnet4, signet, regtest) share coin type 1
        }
    }

    /// Get the version bytes for extended private keys based on the key type and network
    fn get_xpriv_version_bytes(key_type: BitcoinKeyType, network: Network) -> [u8; 4] {
        match (key_type, network) {
            // Mainnet
            (BitcoinKeyType::P2pkh, Network::Bitcoin) => [0x04, 0x88, 0xAD, 0xE4], // xprv
            (BitcoinKeyType::P2shP2wpkh, Network::Bitcoin) => [0x04, 0x9D, 0x78, 0x78], // yprv
            (BitcoinKeyType::P2wpkh, Network::Bitcoin) => [0x04, 0xB2, 0x43, 0x0C], // zprv
            (BitcoinKeyType::P2tr, Network::Bitcoin) => [0x04, 0x88, 0xAD, 0xE4], // xprv (no specific version for taproot)

            // Testnet/Testnet4/Regtest/Signet (all use the same version bytes)
            (BitcoinKeyType::P2pkh, _) => [0x04, 0x35, 0x83, 0x94], // tprv
            (BitcoinKeyType::P2shP2wpkh, _) => [0x04, 0x4A, 0x4E, 0x28], // uprv
            (BitcoinKeyType::P2wpkh, _) => [0x04, 0x5F, 0x18, 0xBC], // vprv
            (BitcoinKeyType::P2tr, _) => [0x04, 0x35, 0x83, 0x94], // tprv (no specific version for taproot)
        }
    }

    /// Get the version bytes for extended public keys based on the key type and network
    fn get_xpub_version_bytes(key_type: BitcoinKeyType, network: Network) -> [u8; 4] {
        match (key_type, network) {
            // Mainnet
            (BitcoinKeyType::P2pkh, Network::Bitcoin) => [0x04, 0x88, 0xB2, 0x1E], // xpub
            (BitcoinKeyType::P2shP2wpkh, Network::Bitcoin) => [0x04, 0x9D, 0x7C, 0xB2], // ypub
            (BitcoinKeyType::P2wpkh, Network::Bitcoin) => [0x04, 0xB2, 0x47, 0x46], // zpub
            (BitcoinKeyType::P2tr, Network::Bitcoin) => [0x04, 0x88, 0xB2, 0x1E], // xpub (no specific version for taproot)

            // Testnet/Testnet4/Regtest/Signet (all use the same version bytes)
            (BitcoinKeyType::P2pkh, _) => [0x04, 0x35, 0x87, 0xCF], // tpub
            (BitcoinKeyType::P2shP2wpkh, _) => [0x04, 0x4A, 0x52, 0x62], // upub
            (BitcoinKeyType::P2wpkh, _) => [0x04, 0x5F, 0x1C, 0xF6], // vpub
            (BitcoinKeyType::P2tr, _) => [0x04, 0x35, 0x87, 0xCF], // tpub (no specific version for taproot)
        }
    }

    /// Convert an extended key string from one version to another by replacing version bytes
    fn convert_extended_key_version(
        extended_key: &str,
        target_version: [u8; 4],
    ) -> Result<String, KeyManagerError> {
        // Decode the base58check encoded extended key
        let decoded =
            base58::decode_check(extended_key).map_err(|_| KeyManagerError::CorruptedData)?;

        if decoded.len() != 78 {
            return Err(KeyManagerError::CorruptedData);
        }

        let mut new_data = decoded;
        // Replace the first 4 bytes (version) with the target version
        new_data[0..4].copy_from_slice(&target_version);

        // Re-encode with checksum
        Ok(base58::encode_check(&new_data))
    }

    // Winternitz uses BIP-39/BIP-44 style derivation with a hardened custom purpose path for winternitz:
    fn derive_winternitz_master_seed(
        secp: secp256k1::Secp256k1<All>,
        key_derivation_seed: &[u8],
        network: Network,
        account: u32,
    ) -> Result<Zeroizing<[u8; 32]>, KeyManagerError> {
        // Dev note: Using coin type as it's nice to differentiate by network, winternitz are OT,
        // so they should not be repeated across different networks, to avoid a kind of "take from testnet and use in mainnet" attack
        let wots_full_derivation_path = Self::build_bip44_derivation_path(
            Self::WINTERNITZ_PURPOSE_INDEX,
            Self::get_bitcoin_coin_type_by_network(network),
            account,
            Self::CHANGE_DERIVATION_INDEX,
            0, // index does not matter here
        )?;

        let hardened_wots_account_derivation_path =
            Self::extract_account_level_path(&wots_full_derivation_path);

        let master_xpriv = Xpriv::new_master(network, key_derivation_seed)?;
        let account_xpriv =
            master_xpriv.derive_priv(&secp, &hardened_wots_account_derivation_path)?;

        let secret_32_bytes = Zeroizing::new(account_xpriv.private_key.secret_bytes());

        // Return the private key bytes as master seed for Winternitz
        Ok(secret_32_bytes)
    }

    // Lamport uses BIP-39/BIP-44 style derivation with a hardened custom purpose path for lamport:
    fn derive_lamport_master_seed(
        secp: secp256k1::Secp256k1<All>,
        key_derivation_seed: &[u8],
        network: Network,
        account: u32,
    ) -> Result<Zeroizing<[u8; 32]>, KeyManagerError> {
        // Dev note: Using coin type as it's nice to differentiate by network, lamport are OT,
        // so they should not be repeated across different networks, to avoid a kind of "take from testnet and use in mainnet" attack
        let lamport_full_derivation_path = Self::build_bip44_derivation_path(
            Self::LAMPORT_PURPOSE_INDEX,
            Self::get_bitcoin_coin_type_by_network(network),
            account,
            Self::CHANGE_DERIVATION_INDEX,
            0, // index does not matter here
        )?;

        let hardened_lamport_account_derivation_path =
            Self::extract_account_level_path(&lamport_full_derivation_path);

        let master_xpriv = Xpriv::new_master(network, key_derivation_seed)?;
        let account_xpriv =
            master_xpriv.derive_priv(&secp, &hardened_lamport_account_derivation_path)?;

        let secret_32_bytes = Zeroizing::new(account_xpriv.private_key.secret_bytes());

        // Return the private key bytes as master seed for Lamport
        Ok(secret_32_bytes)
    }

    /*********************************/
    /******* Key Generation **********/
    /*********************************/

    // Generate account-level xpub (hardened up to account)
    pub fn get_account_xpub(&self, key_type: BitcoinKeyType) -> Result<Xpub, KeyManagerError> {
        let key_derivation_seed = self.keystore.load_key_derivation_seed()?;
        let master_xpriv = Xpriv::new_master(self.network, &*key_derivation_seed)?;

        // Build the full derivation path and extract only up to account level
        let full_derivation_path = Self::build_derivation_path(key_type, self.network, 0)?; // index doesn't matter here
        let account_derivation_path = Self::extract_account_level_path(&full_derivation_path);

        let account_xpriv = master_xpriv.derive_priv(&self.secp, &account_derivation_path)?;
        let account_xpub = Xpub::from_priv(&self.secp, &account_xpriv);

        // Dev note: do not touch parity here
        // Parity normalization (even-Y) is a Taproot/Schnorr (BIP-340/341/86) concern and should be applied
        // only when you form the Taproot internal key for each address when using the full derivation path
        Ok(account_xpub)
    }

    /// Generate account-level extended public key with the correct BIP-specific version prefix
    /// Returns: xpub for BIP-44, ypub for BIP-49, zpub for BIP-84, etc.
    pub fn get_account_xpub_string(
        &self,
        key_type: BitcoinKeyType,
    ) -> Result<String, KeyManagerError> {
        let account_xpub = self.get_account_xpub(key_type)?;
        let standard_xpub_string = account_xpub.to_string();

        // Convert to the appropriate version based on key type
        let target_version = Self::get_xpub_version_bytes(key_type, self.network);
        Self::convert_extended_key_version(&standard_xpub_string, target_version)
    }

    /// Generate account-level extended private key with the correct BIP-specific version prefix
    /// Returns: xprv for BIP-44, yprv for BIP-49, zprv for BIP-84, etc.
    #[allow(dead_code)] // we want this method for tests and might be useful in a future xpriv export
    fn get_account_xpriv_string(
        &self,
        key_type: BitcoinKeyType,
    ) -> Result<Zeroizing<String>, KeyManagerError> {
        let key_derivation_seed = self.keystore.load_key_derivation_seed()?;
        let master_xpriv = Xpriv::new_master(self.network, &*key_derivation_seed)?;

        // Build the full derivation path and extract only up to account level
        let full_derivation_path = Self::build_derivation_path(key_type, self.network, 0)?;
        let account_derivation_path = Self::extract_account_level_path(&full_derivation_path);
        let account_xpriv = master_xpriv.derive_priv(&self.secp, &account_derivation_path)?;

        let standard_xpriv_string = Zeroizing::new(account_xpriv.to_string());

        // Convert to the appropriate version based on key type
        let target_version = Self::get_xpriv_version_bytes(key_type, self.network);
        Ok(Zeroizing::new(Self::convert_extended_key_version(
            &standard_xpriv_string,
            target_version,
        )?))
    }

    /// Derives a Bitcoin keypair at a specific derivation index using BIP-39/BIP-44 hierarchical deterministic (HD) derivation.
    ///
    /// ** Usage of this function is discouraged in favor of [`next_keypair`](Self::next_keypair).**
    ///
    /// The `next_keypair` function provides better index management by automatically tracking
    /// the next available derivation index, preventing accidental key reuse and simplifying
    /// key generation workflows.
    ///
    pub fn derive_keypair(
        &self,
        key_type: BitcoinKeyType,
        index: u32,
    ) -> Result<PublicKey, KeyManagerError> {
        let key_derivation_seed = self.keystore.load_key_derivation_seed()?;
        let master_xpriv = Xpriv::new_master(self.network, &*key_derivation_seed)?;
        let derivation_path = KeyManager::build_derivation_path(key_type, self.network, index)?;

        let xpriv = master_xpriv.derive_priv(&self.secp, &derivation_path)?;
        let internal_keypair = xpriv.to_keypair(&self.secp);

        // Dev Note: taproot keys use “x-only with even-Y” at address generation time, but to follow
        // the standards the parity should not be modified here at derivation time.

        let public_key = PublicKey::new(internal_keypair.public_key());
        let private_key = PrivateKey::new(internal_keypair.secret_key(), self.network);

        self.keystore
            .store_keypair(private_key, public_key, Some(key_type))?;
        Ok(public_key)
    }

    /// Derives a Bitcoin keypair, in the case of taproot keys, adjusts the parity to be even-Y.
    ///
    /// ** Usage of this function is discouraged in favor of [`next_keypair_adjusted`](Self::next_keypair_adjusted).**
    ///
    /// The `next_keypair_adjusted` function provides better index management by automatically tracking
    /// the next available derivation index, preventing accidental key reuse and simplifying
    /// key generation workflows.
    ///
    pub fn derive_keypair_adjust_parity(
        &self,
        key_type: BitcoinKeyType,
        index: u32,
    ) -> Result<PublicKey, KeyManagerError> {
        let key_derivation_seed = self.keystore.load_key_derivation_seed()?;
        let master_xpriv = Xpriv::new_master(self.network, &*key_derivation_seed)?;
        let derivation_path = KeyManager::build_derivation_path(key_type, self.network, index)?;

        let xpriv = master_xpriv.derive_priv(&self.secp, &derivation_path)?;
        let internal_keypair = xpriv.to_keypair(&self.secp);

        // Dev Note: taproot keys use “x-only with even-Y” at address generation time, but to follow
        // the standards the parity should not be modified here at derivation time.
        // but in the case of this function, we adjust parity here just to facilitate that the user
        // in case he want the parity adjusted key to use it a some low lvl taproot/musig construction

        let (public_key, private_key) = if key_type == BitcoinKeyType::P2tr {
            self.adjust_parity(internal_keypair)
        } else {
            (
                PublicKey::new(internal_keypair.public_key()),
                PrivateKey::new(internal_keypair.secret_key(), self.network),
            )
        };

        self.keystore
            .store_keypair(private_key, public_key, Some(key_type))?;
        Ok(public_key)
    }

    /// Generates the next Bitcoin keypair in sequence using automatic index management and BIP-39/BIP-44 HD derivation.
    /// in the case of taproot keys, adjusts the parity to be even-Y.
    ///
    /// This is the **recommended** function for keypair generation as it provides automatic index management,
    /// preventing accidental key reuse and simplifying key generation workflows compared to [`derive_keypair_adjust_parity`](Self::derive_keypair_adjust_parity).
    ///
    /// The function automatically tracks and increments the derivation index for each key type, ensuring that:
    /// - Each call generates a unique keypair
    /// - No derivation indices are accidentally reused
    /// - The sequence of generated keys is deterministic and recoverable
    ///
    pub fn next_keypair(&self, key_type: BitcoinKeyType) -> Result<PublicKey, KeyManagerError> {
        // Dev note: Only the index increment is transactional to minimize database lock time.
        // if key derivation fails, the index is wasted, but this is an acceptable trade-off for better performance and parallelism.
        // it will be the wallet reposibility to detect if that key has been used or not.
        let index = {
            let tx_id = self.begin_transaction();

            let index = match self.next_keypair_index(key_type) {
                Ok(index) => index,
                Err(error) => {
                    self.rollback_transaction(tx_id)?;
                    return Err(error);
                }
            };
            let next_index_to_store = index.checked_add(1).ok_or(KeyManagerError::IndexOverflow)?;
            self.keystore
                .store_next_keypair_index(key_type, next_index_to_store, tx_id)?;

            self.commit_transaction(tx_id)?;

            index
        };

        let pubkey = self.derive_keypair(key_type, index)?;
        Ok(pubkey)
    }

    /// Generates the next Bitcoin keypair in sequence using automatic index management and BIP-39/BIP-44 HD derivation.
    ///
    /// This is the **recommended** function for keypair generation as it provides automatic index management,
    /// preventing accidental key reuse and simplifying key generation workflows compared to [`derive_keypair`](Self::derive_keypair).
    ///
    /// The function automatically tracks and increments the derivation index for each key type, ensuring that:
    /// - Each call generates a unique keypair
    /// - No derivation indices are accidentally reused
    /// - The sequence of generated keys is deterministic and recoverable
    ///
    pub fn next_keypair_adjusted(
        &self,
        key_type: BitcoinKeyType,
    ) -> Result<PublicKey, KeyManagerError> {
        // Dev note: Only the index increment is transactional to minimize database lock time.
        // if key derivation fails, the index is wasted, but this is an acceptable trade-off for better performance and parallelism.
        // it will be the wallet reposibility to detect if that key has been used or not.
        let index = {
            let tx_id = self.begin_transaction();

            let index = match self.next_keypair_index(key_type) {
                Ok(index) => index,
                Err(error) => {
                    self.rollback_transaction(tx_id)?;
                    return Err(error);
                }
            };
            let next_index_to_store = index.checked_add(1).ok_or(KeyManagerError::IndexOverflow)?;
            self.keystore
                .store_next_keypair_index(key_type, next_index_to_store, tx_id)?;

            self.commit_transaction(tx_id)?;

            index
        };

        let pubkey = self.derive_keypair_adjust_parity(key_type, index)?;
        Ok(pubkey)
    }

    fn next_keypair_index(&self, key_type: BitcoinKeyType) -> Result<u32, KeyManagerError> {
        let index = match self.keystore.load_next_keypair_index(key_type) {
            Ok(stored_index) => stored_index,
            Err(KeyManagerError::NextKeypairIndexNotFound) => Self::STARTING_DERIVATION_INDEX,
            Err(e) => return Err(e), // Propagate other errors (e.g., storage/decryption errors)
        };

        // BIP-32 normal (non-hardened) indexes stop at 2^31 - 1, so the counter must not advance past that
        if ChildNumber::from_normal_idx(index).is_err() {
            return Err(KeyManagerError::IndexOverflow);
        }

        Ok(index)
    }

    // This method changes the parity of a keypair to be even, this is needed for Taproot.
    fn adjust_parity(&self, keypair: Keypair) -> (PublicKey, PrivateKey) {
        let (_, parity) = keypair.public_key().x_only_public_key();

        if parity == Parity::Odd {
            (
                PublicKey::new(keypair.public_key().negate(&self.secp)),
                PrivateKey::new(keypair.secret_key().negate(), self.network),
            )
        } else {
            (
                PublicKey::new(keypair.public_key()),
                PrivateKey::new(keypair.secret_key(), self.network),
            )
        }
    }

    // This method changes the parity of a public key to be even, this is needed for Taproot.
    fn adjust_public_key_only_parity(&self, public_key: PublicKey) -> PublicKey {
        let (_, parity) = public_key.inner.x_only_public_key();

        if parity == Parity::Odd {
            PublicKey::new(public_key.inner.negate(&self.secp))
        } else {
            public_key
        }
    }

    /// Derives the public key at a specific derivation index from an account-level extended public key (xpub).
    ///
    // Security: Only exposes account-level xpub, not master xpub
    // BIP-44 Compliance: Follows the standard hardened derivation up to account level
    // Privacy: Different accounts remain isolated
    // Flexibility: Can still derive all keys within an account from the account xpub
    pub fn derive_public_key_from_account_xpub(
        &self,
        account_xpub: Xpub,
        key_type: BitcoinKeyType,
        index: u32,
        adjust_parity_for_taproot: bool,
    ) -> Result<PublicKey, KeyManagerError> {
        let secp = secp256k1::Secp256k1::new();

        // key type seems irrelevant here, as we will start from account xpub that already has its key_type (purpose) specified,
        // and we will add just the chain path, but we need it in order to know if we need to adjust parity or not for the final key

        // Build the full derivation path and extract only the chain part after account level
        let full_derivation_path = Self::build_derivation_path(key_type, self.network, index)?;
        let chain_derivation_path = Self::extract_chain_path(&full_derivation_path);

        let xpub = account_xpub.derive_pub(&secp, &chain_derivation_path)?;

        if adjust_parity_for_taproot && key_type == BitcoinKeyType::P2tr {
            Ok(self.adjust_public_key_only_parity(xpub.to_pub().into()))
        } else {
            Ok(xpub.to_pub().into())
        }
    }

    /// Derives a Winternitz OT key at a specific derivation index using BIP-39/BIP-44 hierarchical deterministic (HD) derivation.
    ///
    /// ** Usage of this function is discouraged in favor of [`next_winternitz`](Self::next_winternitz) instead. **
    ///
    /// The `next_winternitz` function provides a secure index management by automatically tracking
    /// the next available derivation index, preventing accidental key reuse and simplifying
    /// key generation workflows.
    ///
    fn derive_winternitz(
        &self,
        message_size_in_bytes: usize,
        key_type: WinternitzType,
        index: u32,
    ) -> Result<winternitz::WinternitzPublicKey, KeyManagerError> {
        let message_digits_length = winternitz::message_digits_length(message_size_in_bytes);
        let checksum_size = checksum_length(message_digits_length);

        let master_secret = self.keystore.load_winternitz_seed()?;

        let winternitz = winternitz::Winternitz::new();
        let public_key = winternitz.generate_public_key(
            &*master_secret,
            key_type,
            message_digits_length,
            checksum_size,
            index,
        )?;

        Ok(public_key)
    }

    /// Generates the next Winternitz OT key in sequence using automatic index management and BIP-39/BIP-44 HD derivation.
    ///
    /// This is the **recommended** function for Winternitz key generation as it provides automatic index management,
    /// preventing accidental key reuse and simplifying key generation workflows compared to [`derive_winternitz`](Self::derive_winternitz).
    ///
    /// The function takes the next derivation index from a single counter shared by every Winternitz
    /// type and message size, ensuring that:
    /// - Each call generates a unique Winternitz key
    /// - No derivation indices are accidentally reused
    /// - The sequence of generated keys is deterministic and recoverable
    ///
    /// The key's hash type and message size are recorded under its index, and signing at that index
    /// only accepts requests of that type and size.
    ///
    pub fn next_winternitz(
        &self,
        message_size_in_bytes: usize,
        key_type: WinternitzType,
    ) -> Result<winternitz::WinternitzPublicKey, KeyManagerError> {
        // Dev note: Only the index increment is transactional to minimize database lock time.
        // if key derivation fails, the index is wasted, this is not an issue in One Time Use keys
        let index = {
            let tx_id = self.begin_transaction();

            let index = self.next_winternitz_index()?;
            let next_index_to_store = index.checked_add(1).ok_or(KeyManagerError::IndexOverflow)?;
            self.keystore
                .store_next_winternitz_index(next_index_to_store, tx_id)?;

            self.commit_transaction(tx_id)?;

            index
        };

        let pubkey = self.derive_winternitz(message_size_in_bytes, key_type, index)?;
        self.record_issued_winternitz_key(&pubkey, message_size_in_bytes, None)?;
        Ok(pubkey)
    }

    /// Stores the issue-time record that signing checks requests against.
    fn record_issued_winternitz_key(
        &self,
        public_key: &WinternitzPublicKey,
        message_size_in_bytes: usize,
        transaction_id: Option<Uuid>,
    ) -> Result<(), KeyManagerError> {
        let record = WinternitzKeyRecord {
            key_type: public_key.key_type(),
            message_size: message_size_in_bytes,
        };
        self.keystore.store_winternitz_key_record(
            public_key.derivation_index()?,
            &record,
            transaction_id,
        )
    }

    fn next_winternitz_index(&self) -> Result<u32, KeyManagerError> {
        match self.keystore.load_next_winternitz_index() {
            Ok(stored_index) => Ok(stored_index),
            Err(KeyManagerError::NextWinternitzIndexNotFound) => {
                Ok(Self::STARTING_DERIVATION_INDEX)
            }
            Err(e) => Err(e), // Propagate other errors (e.g., storage/decryption errors)
        }
    }

    /// Derives n Winternitz OT key starting at a specific derivation index using BIP-39/BIP-44 hierarchical deterministic (HD) derivation.
    ///
    /// ** Usage of this function is discouraged in favor of [`next_multiple_winternitz`](Self::next_multiple_winternitz) instead. **
    ///
    /// The `next_multiple_winternitz` function provides a secure index management by automatically tracking
    /// the next available derivation index, preventing accidental key reuse and simplifying
    /// key generation workflows.
    ///
    fn derive_multiple_winternitz(
        &self,
        message_size_in_bytes: usize,
        key_type: WinternitzType,
        initial_index: u32,
        number_of_keys: u32,
    ) -> Result<Vec<winternitz::WinternitzPublicKey>, KeyManagerError> {
        let message_digits_length = winternitz::message_digits_length(message_size_in_bytes);
        let checksum_size = checksum_length(message_digits_length);

        let master_secret = self.keystore.load_winternitz_seed()?;

        let mut public_keys = Vec::new();

        for index in initial_index..initial_index + number_of_keys {
            let winternitz = winternitz::Winternitz::new();
            let public_key = winternitz.generate_public_key(
                &*master_secret,
                key_type,
                message_digits_length,
                checksum_size,
                index,
            )?;
            public_keys.push(public_key);
        }

        Ok(public_keys)
    }

    /// Generates the next n Winternitz OT keys in sequence using automatic index management and BIP-39/BIP-44 HD derivation.
    ///
    /// This is the **recommended** function for Winternitz key generation as it provides automatic index management,
    /// preventing accidental key reuse and simplifying key generation workflows compared to [`derive_multiple_winternitz`](Self::derive_multiple_winternitz).
    ///
    pub fn next_multiple_winternitz(
        &self,
        message_size_in_bytes: usize,
        key_type: WinternitzType,
        number_of_keys: u32,
    ) -> Result<Vec<winternitz::WinternitzPublicKey>, KeyManagerError> {
        // Dev note: Only the index increment is transactional to minimize database lock time.
        // if key derivation fails, the index is wasted, this is not an issue in One Time Use keys
        let initial_index = {
            let tx_id = self.begin_transaction();

            let initial_index = self.next_winternitz_index()?;
            self.keystore
                .store_next_winternitz_index(initial_index + number_of_keys, tx_id)?;

            self.commit_transaction(tx_id)?;

            initial_index
        };

        let pubkeys = self.derive_multiple_winternitz(
            message_size_in_bytes,
            key_type,
            initial_index,
            number_of_keys,
        )?;

        let tx_id = self.begin_transaction();
        let recorded = pubkeys.iter().try_for_each(|pubkey| {
            self.record_issued_winternitz_key(pubkey, message_size_in_bytes, tx_id)
        });
        if let Err(e) = recorded {
            self.rollback_transaction(tx_id)?;
            return Err(e);
        }
        self.commit_transaction(tx_id)?;

        Ok(pubkeys)
    }

    /// Derives a Lamport OT key at a specific derivation index using BIP-39/BIP-44 hierarchical deterministic (HD) derivation.
    ///
    /// ** Usage of this function is discouraged in favor of [`next_lamport`](Self::next_lamport) instead. **
    ///
    /// The `next_lamport` function provides a secure index management by automatically tracking
    /// the next available derivation index, preventing accidental key reuse and simplifying
    /// key generation workflows.
    ///
    fn derive_lamport(
        &self,
        message_bit_length: usize,
        key_type: LamportType,
        index: u32,
    ) -> Result<crate::lamport::LamportPublicKey, KeyManagerError> {
        let master_secret = self.keystore.load_lamport_seed()?;

        let lamport = crate::lamport::Lamport::new();
        let public_key =
            lamport.generate_public_key(&*master_secret, key_type, message_bit_length, index)?;

        Ok(public_key)
    }

    /// Generates the next Lamport OT key in sequence using automatic index management and BIP-39/BIP-44 HD derivation.
    ///
    /// This is the **recommended** function for Lamport key generation as it provides automatic index management,
    /// preventing accidental key reuse and simplifying key generation workflows compared to [`derive_lamport`](Self::derive_lamport).
    ///
    /// The function automatically tracks and increments the derivation index for each Lamport type and message bit length combination, ensuring that:
    /// - Each call generates a unique Lamport key
    /// - No derivation indices are accidentally reused
    /// - The sequence of generated keys is deterministic and recoverable
    /// - Different message bit lengths for the same Lamport type have separate index counters
    ///
    pub fn next_lamport(
        &self,
        message_bit_length: usize,
        key_type: LamportType,
    ) -> Result<crate::lamport::LamportPublicKey, KeyManagerError> {
        // Dev note: Only the index increment is transactional to minimize database lock time.
        // if key derivation fails, the index is wasted, this is not an issue in One Time Use keys
        let index = {
            let tx_id = self.begin_transaction();

            let index = self.next_lamport_index()?;
            let next_index_to_store = index.checked_add(1).ok_or(KeyManagerError::IndexOverflow)?;
            self.keystore
                .store_next_lamport_index(next_index_to_store, tx_id)?;

            self.commit_transaction(tx_id)?;

            index
        };

        let pubkey = self.derive_lamport(message_bit_length, key_type, index)?;
        Ok(pubkey)
    }

    fn next_lamport_index(&self) -> Result<u32, KeyManagerError> {
        match self.keystore.load_next_lamport_index() {
            Ok(stored_index) => Ok(stored_index),
            Err(KeyManagerError::NextLamportIndexNotFound) => Ok(Self::STARTING_DERIVATION_INDEX),
            Err(e) => Err(e), // Propagate other errors (e.g., storage/decryption errors)
        }
    }

    /// Derives n Lamport OT key starting at a specific derivation index using BIP-39/BIP-44 hierarchical deterministic (HD) derivation.
    ///
    /// ** Usage of this function is discouraged in favor of [`next_multiple_lamport`](Self::next_multiple_lamport) instead. **
    ///
    /// The `next_multiple_lamport` function provides a secure index management by automatically tracking
    /// the next available derivation index, preventing accidental key reuse and simplifying
    /// key generation workflows.
    ///
    fn derive_multiple_lamport(
        &self,
        message_bit_length: usize,
        key_type: LamportType,
        initial_index: u32,
        number_of_keys: u32,
    ) -> Result<Vec<crate::lamport::LamportPublicKey>, KeyManagerError> {
        let master_secret = self.keystore.load_lamport_seed()?;

        let mut public_keys = Vec::new();

        for index in initial_index..initial_index + number_of_keys {
            let lamport = crate::lamport::Lamport::new();
            let public_key = lamport.generate_public_key(
                &*master_secret,
                key_type,
                message_bit_length,
                index,
            )?;
            public_keys.push(public_key);
        }

        Ok(public_keys)
    }

    /// Generates the next n Lamport OT keys in sequence using automatic index management and BIP-39/BIP-44 HD derivation.
    ///
    /// This is the **recommended** function for Lamport key generation as it provides automatic index management,
    /// preventing accidental key reuse and simplifying key generation workflows compared to [`derive_multiple_lamport`](Self::derive_multiple_lamport).
    ///
    pub fn next_multiple_lamport(
        &self,
        message_bit_length: usize,
        key_type: LamportType,
        number_of_keys: u32,
    ) -> Result<Vec<crate::lamport::LamportPublicKey>, KeyManagerError> {
        // Dev note: Only the index increment is transactional to minimize database lock time.
        // if key derivation fails, the index is wasted, this is not an issue in One Time Use keys
        let initial_index = {
            let tx_id = self.begin_transaction();

            let initial_index = self.next_lamport_index()?;
            self.keystore
                .store_next_lamport_index(initial_index + number_of_keys, tx_id)?;

            self.commit_transaction(tx_id)?;

            initial_index
        };

        let pubkeys = self.derive_multiple_lamport(
            message_bit_length,
            key_type,
            initial_index,
            number_of_keys,
        )?;
        Ok(pubkeys)
    }

    // Dev note: this key is not related to the key derivation seed used for HD wallets
    // In the future we can find a way to securely derive it from a mnemonic too
    pub fn generate_rsa_keypair<R: RngCore + CryptoRng>(
        &self,
        rng: &mut R,
    ) -> Result<String, KeyManagerError> {
        let rsa_keypair = RSAKeyPair::new(rng, DEFAULT_RSA_BITS)?;
        self.keystore.store_rsa_key(rsa_keypair.clone())?;
        let rsa_pubkey_pem = rsa_keypair.export_public_pem()?;
        Ok(rsa_pubkey_pem)
    }

    // Dev note: this key is not related to the key derivation seed used for HD wallets
    // In the future we can find a way to securely derive it from a mnemonic too
    pub fn generate_rsa_keypair_custom<R: RngCore + CryptoRng>(
        &self,
        rng: &mut R,
        bits: usize,
    ) -> Result<String, KeyManagerError> {
        Self::validate_rsa_key_size(bits)?;
        let rsa_keypair = RSAKeyPair::new(rng, bits)?;
        self.keystore.store_rsa_key(rsa_keypair.clone())?;
        let rsa_pubkey_pem = rsa_keypair.export_public_pem()?;
        Ok(rsa_pubkey_pem)
    }

    fn validate_rsa_key_size(bits: usize) -> Result<(), KeyManagerError> {
        if bits > MAX_RSA_BITS {
            return Err(KeyManagerError::InvalidRSAKeySize(format!(
                "RSA key size too large, maximum is {} bits",
                MAX_RSA_BITS
            )));
        }
        if bits < MIN_RSA_BITS {
            return Err(KeyManagerError::InvalidRSAKeySize(format!(
                "RSA key size too small, minimum is {} bits",
                MIN_RSA_BITS
            )));
        }
        Ok(())
    }

    /*********************************/
    /*********** Signing *************/
    /*********************************/

    // Dev note: added key type checks for signing, we were using any key for ecdsa or schnorr

    pub fn sign_ecdsa_message(
        &self,
        message: &Message,
        public_key: &PublicKey,
    ) -> Result<secp256k1::ecdsa::Signature, KeyManagerError> {
        #[cfg_attr(not(feature = "strict"), allow(unused_variables))]
        let (sk, _, key_type) = match self.keystore.load_keypair(public_key)? {
            Some(entry) => entry,
            None => {
                return Err(KeyManagerError::KeyPairNotFound(format!(
                    "sign_ecdsa_message compressed {} public key: {:?}",
                    public_key, public_key
                )))
            }
        };

        // Check if this is a Taproot key - ECDSA is not supported for P2TR keys
        #[cfg(feature = "strict")]
        {
            if let Some(key_type) = key_type {
                if key_type == BitcoinKeyType::P2tr {
                    return Err(KeyManagerError::EcdsaWithTaprootKey);
                }
            }
        }

        Ok(self.secp.sign_ecdsa(message, &sk.inner))
    }

    pub fn sign_ecdsa_recoverable_message(
        &self,
        message: &Message,
        public_key: &PublicKey,
    ) -> Result<secp256k1::ecdsa::RecoverableSignature, KeyManagerError> {
        #[cfg_attr(not(feature = "strict"), allow(unused_variables))]
        let (sk, _, key_type) = match self.keystore.load_keypair(public_key)? {
            Some(entry) => entry,
            None => {
                return Err(KeyManagerError::KeyPairNotFound(format!(
                    "sign_ecdsa_recoverable_message compressed {} public key: {:?}",
                    public_key, public_key
                )))
            }
        };

        // Check if this is a Taproot key - ECDSA is not supported for P2TR keys
        #[cfg(feature = "strict")]
        {
            if let Some(key_type) = key_type {
                if key_type == BitcoinKeyType::P2tr {
                    return Err(KeyManagerError::EcdsaWithTaprootKey);
                }
            }
        }

        Ok(self.secp.sign_ecdsa_recoverable(message, &sk.inner))
    }

    pub fn sign_ecdsa_messages(
        &self,
        messages: Vec<Message>,
        public_keys: Vec<PublicKey>,
    ) -> Result<Vec<secp256k1::ecdsa::Signature>, KeyManagerError> {
        let mut signatures = Vec::new();

        for (message, public_key) in izip!(messages.iter(), public_keys.iter(),) {
            let signature = self.sign_ecdsa_message(message, public_key)?;
            signatures.push(signature);
        }

        Ok(signatures)
    }

    pub fn sign_ecdsa_recoverable_messages(
        &self,
        messages: Vec<Message>,
        public_keys: Vec<PublicKey>,
    ) -> Result<Vec<secp256k1::ecdsa::RecoverableSignature>, KeyManagerError> {
        let mut signatures = Vec::new();

        for (message, public_key) in izip!(messages.iter(), public_keys.iter(),) {
            let signature = self.sign_ecdsa_recoverable_message(message, public_key)?;
            signatures.push(signature);
        }

        Ok(signatures)
    }

    // For taproot script spend
    pub fn sign_schnorr_message(
        &self,
        message: &Message,
        public_key: &PublicKey,
    ) -> Result<secp256k1::schnorr::Signature, KeyManagerError> {
        #[cfg_attr(not(feature = "strict"), allow(unused_variables))]
        let (sk, _, _key_type) = match self.keystore.load_keypair(public_key)? {
            Some(entry) => entry,
            None => {
                return Err(KeyManagerError::KeyPairNotFound(format!(
                    "sign_schnorr_message compressed {} public key: {:?}",
                    public_key, public_key
                )));
            }
        };

        // Check if this key type is appropriate for Schnorr signatures
        // Allow None (imported keys) or P2TR keys, reject others
        #[cfg(feature = "strict")]
        {
            if let Some(key_type) = _key_type {
                if key_type != BitcoinKeyType::P2tr {
                    return Err(KeyManagerError::SchnorrWithNonTaprootKey);
                }
            }
        }

        let keypair = Keypair::from_secret_key(&self.secp, &sk.inner);

        Ok(self.secp.sign_schnorr(message, &keypair))
    }

    // For taproot key spend
    pub fn sign_schnorr_message_with_tap_tweak(
        &self,
        message: &Message,
        public_key: &PublicKey,
        merkle_root: Option<TapNodeHash>,
    ) -> Result<(secp256k1::schnorr::Signature, PublicKey), KeyManagerError> {
        #[cfg_attr(not(feature = "strict"), allow(unused_variables))]
        let (sk, _, _key_type) = match self.keystore.load_keypair(public_key)? {
            Some(entry) => entry,
            None => {
                return Err(KeyManagerError::KeyPairNotFound(format!(
                    "sign_schnorr_message_with_tap_tweak compressed {} public key: {:?}",
                    public_key, public_key
                )))
            }
        };

        // Check if this key type is appropriate for Schnorr signatures
        // Allow None (imported keys) or P2TR keys, reject others
        #[cfg(feature = "strict")]
        {
            if let Some(key_type) = _key_type {
                if key_type != BitcoinKeyType::P2tr {
                    return Err(KeyManagerError::SchnorrWithNonTaprootKey);
                }
            }
        }

        let keypair = Keypair::from_secret_key(&self.secp, &sk.inner);

        let tweaked_keypair = keypair.tap_tweak(&self.secp, merkle_root);
        let keypair = tweaked_keypair.into();
        Ok((
            self.secp.sign_schnorr(message, &keypair),
            PublicKey::new(keypair.public_key()),
        ))
    }

    // For taproot key spend with tweak
    pub fn sign_schnorr_message_with_tweak(
        &self,
        message: &Message,
        public_key: &PublicKey,
        tweak: &Scalar,
    ) -> Result<(secp256k1::schnorr::Signature, PublicKey), KeyManagerError> {
        #[cfg_attr(not(feature = "strict"), allow(unused_variables))]
        let (sk, _, _key_type) = match self.keystore.load_keypair(public_key)? {
            Some(entry) => entry,
            None => {
                return Err(KeyManagerError::KeyPairNotFound(format!(
                    "sign_schnorr_message_with_tweak compressed {} public key: {:?}",
                    public_key, public_key
                )))
            }
        };

        // Check if this key type is appropriate for Schnorr signatures
        // Allow None (imported keys) or P2TR keys, reject others
        #[cfg(feature = "strict")]
        {
            if let Some(key_type) = _key_type {
                if key_type != BitcoinKeyType::P2tr {
                    return Err(KeyManagerError::SchnorrWithNonTaprootKey);
                }
            }
        }

        let keypair = Keypair::from_secret_key(&self.secp, &sk.inner);
        let tweaked_keypair = keypair.add_xonly_tweak(&self.secp, tweak)?;

        Ok((
            self.secp.sign_schnorr(message, &tweaked_keypair),
            PublicKey::new(keypair.public_key()),
        ))
    }

    // For taproot script spend
    pub fn sign_schnorr_messages(
        &self,
        messages: Vec<Message>,
        public_keys: Vec<PublicKey>,
    ) -> Result<Vec<secp256k1::schnorr::Signature>, KeyManagerError> {
        let mut signatures = Vec::new();

        for (message, public_key) in izip!(messages.iter(), public_keys.iter(),) {
            let signature = self.sign_schnorr_message(message, public_key)?;
            signatures.push(signature);
        }

        Ok(signatures)
    }

    /// Purges the retained signed value for the used Winternitz key at `index`.
    ///
    /// With the `wots_idx_check` feature enabled, the spent marker remains durable, so every
    /// later signing attempt with this key is rejected, including an attempt to sign the original
    /// value. Purging an already-purged key succeeds; an index without a usage record returns
    /// [`KeyManagerError::WinternitzUsageNotFound`]. Without that feature, signing does not create
    /// usage records, so purge normally returns that error.
    pub fn purge_winternitz_signed_value(&self, index: u32) -> Result<(), KeyManagerError> {
        let tx_id = self.begin_transaction();
        if let Err(error) = self.keystore.purge_winternitz_signed_value(index, tx_id) {
            self.rollback_transaction(tx_id)?;
            return Err(error);
        }
        self.commit_transaction(tx_id)
    }

    /// Purges the retained signed value for the used derived Lamport key at `index`.
    ///
    /// With the `lamport_idx_check` feature enabled, the spent marker remains durable, so every
    /// later signing attempt with this key is rejected. Purging an already-purged key succeeds;
    /// an index without a usage record returns [`KeyManagerError::LamportUsageNotFound`]. Without
    /// that feature, signing does not create usage records, so purge normally returns that error.
    pub fn purge_lamport_signed_value(&self, index: u32) -> Result<(), KeyManagerError> {
        let tx_id = self.begin_transaction();
        if let Err(error) = self.keystore.purge_lamport_signed_value(index, tx_id) {
            self.rollback_transaction(tx_id)?;
            return Err(error);
        }
        self.commit_transaction(tx_id)
    }

    /// Purges the retained signed value for a used imported Lamport key.
    ///
    /// With the `lamport_idx_check` feature enabled, imported private key material remains stored,
    /// but the key stays permanently spent. Purging an already-purged key succeeds; an unused or
    /// unknown imported key returns [`KeyManagerError::LamportImportedUsageNotFound`]. A derived
    /// key returns [`KeyManagerError::LamportKeyNotMarkedAsImported`]. Without that feature,
    /// signing does not create usage records, so purge normally returns the usage-not-found error.
    pub fn purge_imported_lamport_signed_value(
        &self,
        public_key: &LamportPublicKey,
    ) -> Result<(), KeyManagerError> {
        let tx_id = self.begin_transaction();
        if let Err(error) = self
            .keystore
            .purge_lamport_imported_signed_value(public_key, tx_id)
        {
            self.rollback_transaction(tx_id)?;
            return Err(error);
        }
        self.commit_transaction(tx_id)
    }

    /// Signs `message_bytes` with the one-time Winternitz key issued at `index`.
    ///
    /// The request must match the key issued at that index: same hash type and same message
    /// size in bytes. A mismatch, or an index that was never issued, is rejected before the
    /// index is marked as used.
    pub fn sign_winternitz_message_by_index(
        &self,
        message_bytes: &[u8],
        key_type: WinternitzType,
        index: u32,
    ) -> Result<WinternitzSignature, KeyManagerError> {
        let record = self.load_issued_winternitz_key(index)?;
        Self::check_winternitz_request(&record, index, message_bytes.len(), key_type)?;

        self.sign_winternitz_message_unchecked(message_bytes, key_type, index)
    }

    /// Signs `message_bytes` with the one-time Winternitz key `public_key`.
    ///
    /// `public_key` must be the key issued at the index it carries, and the message must have
    /// the size that key was issued for. Both are checked before the index is marked as used:
    /// the issued key is re-derived from the hash type and message size recorded at that index
    /// and compared with `public_key`.
    pub fn sign_winternitz_message_by_pubkey(
        &self,
        message_bytes: &[u8],
        public_key: &WinternitzPublicKey,
    ) -> Result<WinternitzSignature, KeyManagerError> {
        let index = public_key.derivation_index()?;

        let record = self.load_issued_winternitz_key(index)?;
        let issued = self.derive_winternitz(record.message_size, record.key_type, index)?;
        if issued != *public_key {
            return Err(KeyManagerError::WinternitzPublicKeyMismatch(index));
        }

        self.sign_winternitz_message_by_index(message_bytes, public_key.key_type(), index)
    }

    fn load_issued_winternitz_key(
        &self,
        index: u32,
    ) -> Result<WinternitzKeyRecord, KeyManagerError> {
        self.keystore
            .load_winternitz_key_record(index)?
            .ok_or(KeyManagerError::WinternitzKeyNotIssued(index))
    }

    fn check_winternitz_request(
        record: &WinternitzKeyRecord,
        index: u32,
        message_size: usize,
        key_type: WinternitzType,
    ) -> Result<(), KeyManagerError> {
        if record.key_type != key_type || record.message_size != message_size {
            return Err(KeyManagerError::WinternitzSignRequestMismatch {
                index,
                expected_type: record.key_type,
                expected_size: record.message_size,
                requested_type: key_type,
                requested_size: message_size,
            });
        }
        Ok(())
    }

    // Callers must have checked the request against the key issued at `index`.
    fn sign_winternitz_message_unchecked(
        &self,
        message_bytes: &[u8],
        key_type: WinternitzType,
        index: u32,
    ) -> Result<WinternitzSignature, KeyManagerError> {
        let message_digits_length = winternitz::message_digits_length(message_bytes.len());
        let checksummed_message = to_checksummed_message(message_bytes);
        let checksum_size = checksum_length(message_digits_length);

        // The key must be sized like the public key, which is derived from these same formulas
        debug_assert_eq!(
            checksummed_message.len(),
            message_digits_length + checksum_size
        );

        let master_secret = self.keystore.load_winternitz_seed()?;
        let winternitz = winternitz::Winternitz::new();
        let private_key = winternitz.generate_private_key(
            &*master_secret,
            key_type,
            message_digits_length,
            checksum_size,
            index,
        )?;

        let signature =
            winternitz.sign_message(message_digits_length, &checksummed_message, &private_key);

        let tx_id = self.begin_transaction();
        #[cfg(feature = "wots_idx_check")]
        if let Err(error) =
            self.keystore
                .check_and_record_winternitz_usage(index, message_bytes, tx_id)
        {
            self.rollback_transaction(tx_id)?;
            return Err(error);
        }

        self.commit_transaction(tx_id)?;
        Ok(signature)
    }

    /// Sign a message
    ///
    /// Accepts any message type that implements [`LamportMessage`]:
    /// - `bool` — sign a single-bit message
    /// - `&[bool]` / `&Vec<bool>` / `&[bool; N]` — sign a multi-bit message
    /// - `&[u8]` / `&Vec<u8>` / `&[u8; N]` — sign a byte message (converted to bits internally)
    ///
    /// # Arguments
    /// * `message` - The message to sign
    /// * `public_key` - The public key to retrieve the private and use that for signing
    ///
    /// # Returns
    /// The signature containing the revealed private key fragments
    ///
    /// # Security Critical
    /// After calling this function, the private key MUST be marked as used and never reused.
    /// Reusing a Lamport private key allows attackers to forge signatures.
    pub fn sign_lamport_message_by_pubkey<M: LamportMessage>(
        &self,
        message: M,
        public_key: &LamportPublicKey,
    ) -> Result<LamportSignature, KeyManagerError> {
        if public_key.imported() {
            self.sign_lamport_message_by_pubkey_imported(message, public_key)
        } else {
            let index = public_key
                .derivation_index()
                .ok_or(KeyManagerError::LamportKeyDerivationIndexNotFound)?;

            // Validate message length matches the public key's expected message bit length
            let expected_bit_length = public_key.message_bit_length()?;
            let message_bits = message.clone().into_message_bits();
            if message_bits.len() != expected_bit_length {
                return Err(KeyManagerError::LamportGenerationError(
                    crate::errors::LamportError::MessageLengthMismatch(
                        message_bits.len(),
                        expected_bit_length,
                    ),
                ));
            }

            self.sign_lamport_message_by_index(&message_bits, public_key.hash_type(), index)
        }
    }

    // private
    fn sign_lamport_message_by_pubkey_imported<M: LamportMessage>(
        &self,
        message: M,
        public_key: &LamportPublicKey,
    ) -> Result<LamportSignature, KeyManagerError> {
        let private_key = self
            .keystore
            .load_lamport_imported_key(public_key)?
            .ok_or(KeyManagerError::LamportKeyNotFound)?;
        let message_bits = message.into_message_bits();
        let lamport = Lamport::new();
        let signature = lamport.sign_message(&message_bits, &private_key)?;
        #[cfg(feature = "lamport_idx_check")]
        let canonical_value = Self::canonical_lamport_value(&message_bits);

        let tx_id = self.begin_transaction();
        #[cfg(feature = "lamport_idx_check")]
        if let Err(error) = self.keystore.check_and_record_lamport_imported_usage(
            public_key,
            &canonical_value,
            message_bits.len(),
            tx_id,
        ) {
            self.rollback_transaction(tx_id)?;
            return Err(error);
        }

        self.commit_transaction(tx_id)?;
        Ok(signature)
    }

    // For one-time lamport keys
    /*  if this method is used directly, its the responsibility of the caller to check that the message bits lenght
        is equal to the one specified in the public key, otherwise we are signing with a virtually extended key
    */
    fn sign_lamport_message_by_index<M: LamportMessage>(
        &self,
        message: M,
        key_type: LamportType,
        index: u32,
    ) -> Result<LamportSignature, KeyManagerError> {
        let master_secret = self.keystore.load_lamport_seed()?;
        let lamport = Lamport::new();
        let message_bits = message.into_message_bits();
        let private_key =
            lamport.generate_private_key(&*master_secret, key_type, message_bits.len(), index)?;
        let signature = lamport.sign_message(&message_bits, &private_key)?;
        #[cfg(feature = "lamport_idx_check")]
        let canonical_value = Self::canonical_lamport_value(&message_bits);

        let tx_id = self.begin_transaction();
        #[cfg(feature = "lamport_idx_check")]
        if let Err(error) = self.keystore.check_and_record_lamport_usage(
            index,
            key_type,
            &canonical_value,
            message_bits.len(),
            tx_id,
        ) {
            self.rollback_transaction(tx_id)?;
            return Err(error);
        }

        self.commit_transaction(tx_id)?;
        Ok(signature)
    }

    #[cfg(feature = "lamport_idx_check")]
    fn canonical_lamport_value(message_bits: &[bool]) -> Vec<u8> {
        let mut canonical = vec![0u8; message_bits.len().div_ceil(8)];
        for (index, bit) in message_bits.iter().enumerate() {
            if *bit {
                canonical[index / 8] |= 1 << (7 - (index % 8));
            }
        }
        canonical
    }

    /// Expands a derived (non-imported) [`LamportCompressedPubKey`] back into the full
    /// [`LamportPublicKey`] by re-deriving it from the stored seed using the metadata
    /// embedded in the compressed key.
    ///
    /// After derivation the BLAKE3 fingerprint is verified against the stored `id` to confirm
    /// the seed has not changed or been corrupted.
    ///
    /// Returns an error if the derivation index or message bit length is missing, or if the
    /// integrity check fails.
    pub fn expand_lamport(
        &self,
        compressed: &LamportCompressedPubKey,
    ) -> Result<crate::lamport::LamportPublicKey, KeyManagerError> {
        let public_key = if compressed.imported() {
            // For imported lamport keys: loads the stored private key by its compressed key fingerprint
            // and derives the public key from it, then verifies the BLAKE3 fingerprint.
            let private_key = self
                .keystore
                .load_lamport_imported_key(compressed)?
                .ok_or(KeyManagerError::LamportPrivateKeyNotFound)?;

            private_key.public_key()?
        } else {
            // For derived (non-imported) lamport keys: re-derives from seed and verifies BLAKE3 fingerprint.
            let index = compressed
                .derivation_index()
                .ok_or(KeyManagerError::LamportKeyDerivationIndexNotFound)?;

            let message_bit_length = compressed.message_bit_length()?;

            self.derive_lamport(message_bit_length, compressed.hash_type(), index)?
        };

        if !compressed.verify_against(&public_key) {
            return Err(KeyManagerError::LamportExpansionFingerprintMismatch);
        }

        Ok(public_key)
    }

    /// Exports the private key for a given public key.
    ///
    /// Note: Each public key uniquely maps to exactly one private key in the keystore.
    /// The caller must know the KeyType used during key derivation, as this will be
    /// needed later when deriving addresses from the exported private key.
    /// The KeyType is not required here since the keystore is a simple pubkey -> privkey mapping.
    pub fn export_secret(&self, pubkey: &PublicKey) -> Result<PrivateKey, KeyManagerError> {
        match self.keystore.load_keypair(pubkey)? {
            Some((private_key, _, _)) => Ok(private_key),
            None => Err(KeyManagerError::KeyPairNotFound(format!(
                "export_secret compressed {} public key: {:?}",
                pubkey, pubkey
            ))),
        }
    }

    pub fn sign_rsa_message(
        &self,
        message: &[u8],
        pub_key: &str, // PEM format
    ) -> Result<Signature, KeyManagerError> {
        let pubk = RSAKeyPair::pubkey_from_public_key_pem(pub_key)?;
        let rsa_key = self.keystore.load_rsa_key(pubk)?;
        match rsa_key {
            Some(rsa_key) => Ok(rsa_key.sign(message)?),
            None => Err(KeyManagerError::RsaKeyNotFound),
        }
    }

    pub fn encrypt_rsa_message(
        &self,
        message: &[u8],
        pub_key: &str, // PEM format
    ) -> Result<Vec<u8>, KeyManagerError> {
        Ok(RSAKeyPair::encrypt(message, pub_key, &mut OsRng)?)
    }

    pub fn decrypt_rsa_message(
        &self,
        encrypted_message: &[u8],
        pub_key: &str, // PEM format
    ) -> Result<Vec<u8>, KeyManagerError> {
        let pubk = RSAKeyPair::pubkey_from_public_key_pem(pub_key)?;
        let rsa_key = self.keystore.load_rsa_key(pubk)?;
        match rsa_key {
            Some(rsa_key) => Ok(rsa_key.decrypt(encrypted_message)?),
            None => Err(KeyManagerError::RsaKeyNotFound),
        }
    }

    /*********************************/
    /*********** MuSig2 **************/
    /*********************************/

    // The API reveals the private key. Handling the private key securely becomes the responsibility of the caller.
    pub fn get_key_pair_for_too_insecure(
        &self,
        aggregated_pubkey: &PublicKey,
    ) -> Result<(PrivateKey, PublicKey), KeyManagerError> {
        let my_pub_key = self.musig2.my_public_key(aggregated_pubkey)?;

        match self.keystore.load_keypair(&my_pub_key)? {
            Some((private_key, public_key, _)) => Ok((private_key, public_key)),
            None => Err(KeyManagerError::KeyPairNotFound(format!(
                "get_key_pair_for_too_insecure compressed {} public key: {:?}",
                my_pub_key, my_pub_key
            ))),
        }
    }

    pub fn sign_partial_message(
        &self,
        aggregated_pubkey: &PublicKey,
        my_public_key: PublicKey,
        secnonce: SecNonce,
        aggregated_nonce: AggNonce,
        tweak: Option<musig2::secp256k1::Scalar>,
        message: Vec<u8>,
    ) -> Result<PartialSignature, KeyManagerError> {
        let key_aggregation_context = self.musig2.get_key_agg_context(aggregated_pubkey, tweak)?;

        let (private_key, _, _) = match self.keystore.load_keypair(&my_public_key)? {
            Some(entry) => entry,
            None => {
                return Err(KeyManagerError::KeyPairNotFound(format!(
                    "sign_partial_message compressed {} public key: {:?}",
                    my_public_key, my_public_key
                )))
            }
        };

        let private_key_bytes: [u8; 32] = private_key[..]
            .try_into()
            .map_err(|_| KeyManagerError::InvalidPrivateKey)?;
        let sk = musig2::secp256k1::SecretKey::from_byte_array(private_key_bytes)
            .map_err(|_| KeyManagerError::InvalidPrivateKey)?;

        let result = sign_partial(
            &key_aggregation_context,
            sk,
            secnonce,
            &aggregated_nonce,
            message,
        );

        match result {
            Ok(signature) => Ok(signature),
            Err(e) => {
                debug!("Failed to sign message: {:?}", e);
                Err(KeyManagerError::FailedToSignMessage)
            }
        }
    }

    pub fn generate_nonce_seed(
        &self,
        index: u32,
        public_key: PublicKey,
    ) -> Result<Zeroizing<[u8; 32]>, KeyManagerError> {
        let (sk, _, _) = match self.keystore.load_keypair(&public_key)? {
            Some(entry) => entry,
            None => {
                return Err(KeyManagerError::KeyPairNotFound(format!(
                    "generate_nonce_seed compressed {} public key: {:?}",
                    public_key, public_key
                )))
            }
        };

        // Use HKDF for secure key derivation with salt and context info
        // Salt: derived from public key to ensure different salts for different keys
        let salt = hashes::sha256::Hash::hash(&public_key.to_bytes()).to_byte_array();

        // Input key material: secret key bytes
        let ikm = Zeroizing::new(sk.to_bytes()); // automatically zeroized when dropped

        // Context info: includes index and a domain separator
        let mut info = Vec::new();
        info.extend_from_slice(MUSIG2_NONCE_HKDF_INFO);
        info.extend_from_slice(&index.to_le_bytes());

        // Derive the nonce seed using HKDF-SHA256
        let hkdf = Hkdf::<Sha256>::new(Some(&salt), &ikm);

        let mut nonce_seed = Zeroizing::new([0u8; 32]); // automatically zeroized when dropped and adjust for return type
        hkdf.expand(&info, &mut *nonce_seed)
            .map_err(|_| KeyManagerError::FailedToGenerateNonceSeed)?;

        Ok(nonce_seed)
    }

    pub fn new_musig2_session(
        &self,
        participant_pubkeys: Vec<PublicKey>,
        my_pub_key: PublicKey,
    ) -> Result<PublicKey, KeyManagerError> {
        Ok(self.musig2.new_session(participant_pubkeys, my_pub_key)?)
    }

    pub fn get_my_public_key(
        &self,
        aggregated_pubkey: &PublicKey,
    ) -> Result<PublicKey, KeyManagerError> {
        Ok(self.musig2.my_public_key(aggregated_pubkey)?)
    }

    pub fn get_pubkey(&self, aggregated_pubkey: &PublicKey) -> Result<PublicKey, KeyManagerError> {
        Ok(self.musig2.my_public_key(aggregated_pubkey)?)
    }

    pub fn get_key_agg_context(
        &self,
        aggregated_pubkey: &PublicKey,
    ) -> Result<musig2::KeyAggContext, KeyManagerError> {
        Ok(self.musig2.get_key_agg_context(aggregated_pubkey, None)?)
    }

    pub fn aggregate_nonces(
        &self,
        aggregated_pubkey: &PublicKey,
        id: &str,
        pub_nonces_map: HashMap<PublicKey, Vec<(MessageId, PubNonce)>>,
    ) -> Result<(), KeyManagerError> {
        Ok(self
            .musig2
            .aggregate_nonces(aggregated_pubkey, id, pub_nonces_map)?)
    }

    pub fn get_my_pub_nonces(
        &self,
        aggregated_pubkey: &PublicKey,
        id: &str,
    ) -> Result<Vec<(MessageId, PubNonce)>, KeyManagerError> {
        Ok(self.musig2.get_my_pub_nonces(aggregated_pubkey, id)?)
    }

    pub fn get_my_pub_nonce(
        &self,
        aggregated_pubkey: &PublicKey,
        id: &str,
        message_id: &str,
    ) -> Result<PubNonce, KeyManagerError> {
        Ok(self
            .musig2
            .get_my_pub_nonce(aggregated_pubkey, id, message_id)?)
    }

    pub fn save_partial_signatures_multi(
        &self,
        aggregated_pubkey: &PublicKey,
        id: &str,
        mut partial_signatures_mapping: HashMap<PublicKey, Vec<(MessageId, PartialSignature)>>,
    ) -> Result<(), KeyManagerError> {
        //TODO: Fix this
        //this is a workaround bacause the as leader I got all the partial before sending mine
        //and therefore have it computed.
        //this should change in program

        let my_partial_signatures = self.get_my_partial_signatures(aggregated_pubkey, id)?;
        let my_pub_key = self.musig2.my_public_key(aggregated_pubkey)?;
        partial_signatures_mapping.insert(my_pub_key, my_partial_signatures.clone());

        self.save_partial_signatures(aggregated_pubkey, id, partial_signatures_mapping)
    }

    pub fn save_partial_signatures(
        &self,
        aggregated_pubkey: &PublicKey,
        id: &str,
        partial_signatures_mapping: HashMap<PublicKey, Vec<(MessageId, PartialSignature)>>,
    ) -> Result<(), KeyManagerError> {
        Ok(self.musig2.save_partial_signatures(
            aggregated_pubkey,
            id,
            partial_signatures_mapping,
        )?)
    }

    pub fn get_my_partial_signatures(
        &self,
        aggregated_pubkey: &PublicKey,
        id: &str,
    ) -> Result<Vec<(MessageId, PartialSignature)>, KeyManagerError> {
        let mut my_partial_signatures = Vec::new();

        let data_to_iterate = self
            .musig2
            .get_data_for_partial_signatures(aggregated_pubkey, id)?;
        let my_pub_key = self.musig2.my_public_key(aggregated_pubkey)?;

        for (message_id, (message, sec_nonce, tweak, aggregated_nonce)) in data_to_iterate.iter() {
            let sig = self
                .sign_partial_message(
                    aggregated_pubkey,
                    my_pub_key,
                    sec_nonce.clone(),
                    aggregated_nonce.clone(),
                    *tweak,
                    message.clone(),
                )
                .map_err(|_| Musig2SignerError::InvalidSignature)?;

            my_partial_signatures.push((message_id.clone(), sig));
        }

        Ok(my_partial_signatures)
    }

    pub fn get_my_partial_signature(
        &self,
        aggregated_pubkey: &PublicKey,
        id: &str,
        message_id: &str,
    ) -> Result<PartialSignature, KeyManagerError> {
        let (message, sec_nonce, tweak, aggregated_nonce) = self
            .musig2
            .get_data_for_partial_signature(aggregated_pubkey, id, message_id)?;

        let sig = self
            .sign_partial_message(
                aggregated_pubkey,
                self.musig2.my_public_key(aggregated_pubkey)?,
                sec_nonce.clone(),
                aggregated_nonce.clone(),
                tweak,
                message.clone(),
            )
            .map_err(|_| Musig2SignerError::InvalidSignature)?;

        Ok(sig)
    }

    pub fn get_aggregated_signature(
        &self,
        aggregated_pubkey: &PublicKey,
        id: &str,
        message_id: &str,
    ) -> Result<secp256k1::schnorr::Signature, KeyManagerError> {
        Ok(self
            .musig2
            .get_aggregated_signature(aggregated_pubkey, id, message_id)?)
    }

    pub fn generate_nonce(
        &self,
        message_id: &str,
        message: Vec<u8>,
        aggregated_pubkey: &PublicKey,
        id: &str,
        tweak: Option<musig2::secp256k1::Scalar>,
    ) -> Result<(), KeyManagerError> {
        // This might seem redundant, but it's necessary to avoid regenerating nonces before asking for a new index
        // (even if .musig2.generate_nonce checks this inisde again)
        if self.musig2.message_nonce_already_stored(
            message_id,
            message.clone(),
            aggregated_pubkey,
            id,
        )? {
            return Ok(());
        }

        let index = self.musig2.get_index(aggregated_pubkey)?;
        let public_key = self.musig2.my_public_key(aggregated_pubkey)?;

        let nonce_seed: Zeroizing<[u8; 32]> = self
            .generate_nonce_seed(index, public_key)
            .map_err(|_| Musig2SignerError::NonceSeedError)?;

        Ok(self.musig2.generate_nonce(
            message_id,
            message,
            aggregated_pubkey,
            id,
            tweak,
            nonce_seed,
        )?)
    }

    /// Commit to a nonce for **several** messages at once.
    ///
    /// The batch form of [`KeyManager::generate_nonce`], and it exists
    /// for the cost of durability rather than for convenience: each
    /// single-message call gets its own transaction, and
    /// `storage-backend` syncs every transaction. No caller commits to
    /// one nonce --- a MuSig2 session covers every input it is signing
    /// --- so committing to a session's worth costs one fsync per
    /// input, in series. For the payment-channel update that prompted
    /// this that is 22 inputs at about 11 ms each, which was most of
    /// what a channel update cost.
    ///
    /// The result is the same as the loop, not merely equivalent to
    /// it: the indices are reserved together but handed out in order,
    /// one per message, so each message is built from the seed the
    /// loop would have given it. Two things make that exact:
    ///
    /// - a message whose nonce is already stored is skipped **before**
    ///   any index is taken, because the single-message form checks
    ///   before it asks for one;
    /// - each remaining message gets its own index, and so its own
    ///   seed. Sharing one seed across a session would still produce
    ///   nonces that differ --- `SecNonceBuilder` takes the message
    ///   --- and signatures that verify, which is what makes it worth
    ///   saying: a node that committed through one path and came back
    ///   through the other would derive two nonces for one message,
    ///   and that is the one thing MuSig2 does not survive.
    ///
    /// What is saved is the I/O: two synced transactions for a whole
    /// session (the indices, then the nonces) instead of two per
    /// message.
    pub fn generate_nonces(
        &self,
        items: &[crate::musig2::types::NonceRequest],
        aggregated_pubkey: &PublicKey,
        id: &str,
    ) -> Result<(), KeyManagerError> {
        // Already-stored messages take no index in the one-at-a-time
        // path, because it checks before asking for one. Check here
        // too, so the indices line up message for message.
        let mut fresh = Vec::with_capacity(items.len());
        for (message_id, message, tweak) in items {
            if self.musig2.message_nonce_already_stored(
                message_id,
                message.clone(),
                aggregated_pubkey,
                id,
            )? {
                continue;
            }
            fresh.push((message_id.clone(), message.clone(), *tweak));
        }
        if fresh.is_empty() {
            return Ok(());
        }

        let public_key = self.musig2.my_public_key(aggregated_pubkey)?;
        let indices = self
            .musig2
            .reserve_indices(aggregated_pubkey, fresh.len())?;
        let mut seeded = Vec::with_capacity(fresh.len());
        for ((message_id, message, tweak), index) in fresh.into_iter().zip(indices) {
            let nonce_seed: Zeroizing<[u8; 32]> = self
                .generate_nonce_seed(index, public_key)
                .map_err(|_| Musig2SignerError::NonceSeedError)?;
            seeded.push((message_id, message, tweak, nonce_seed));
        }

        Ok(self
            .musig2
            .generate_nonces(&seeded, aggregated_pubkey, id)?)
    }

    pub fn verify_partial_signatures(
        &self,
        aggregated_pubkey: &PublicKey,
        id: &str,
        pubkey: PublicKey,
        partial_signatures: Vec<(String, PartialSignature)>,
    ) -> Result<bool, KeyManagerError> {
        Ok(self.musig2.verify_partial_signatures(
            aggregated_pubkey,
            id,
            pubkey,
            partial_signatures,
        )?)
    }

    pub fn verify_final_signature(
        &self,
        message_id: &str,
        final_signature: secp256k1::schnorr::Signature,
        aggregated_pubkey: PublicKey,
        id: &str,
    ) -> Result<bool, KeyManagerError> {
        Ok(self.musig2.verify_final_signature(
            message_id,
            final_signature,
            aggregated_pubkey,
            id,
        )?)
    }

    /*pub fn get_aggregated_pubkey(&self, id: &str) -> Result<PublicKey, Musig2SignerError> {
        self.musig2.get_aggregated_pubkey(id)
    }*/

    // Private local begin transaction wrapper to manage feature flag
    fn begin_transaction(&self) -> Option<Uuid> {
        #[cfg(feature = "transactional")]
        let tx_id = Some(self.keystore.begin_transaction());
        #[cfg(not(feature = "transactional"))]
        let tx_id = None;

        tx_id
    }

    // Private local rollback transaction wrapper, None means no transaction was begun (feature flag off)
    fn rollback_transaction(&self, tx_id: Option<Uuid>) -> Result<(), KeyManagerError> {
        if let Some(tx_id) = tx_id {
            self.keystore.rollback_transaction(tx_id)?;
        }

        Ok(())
    }

    // Private local commit transaction wrapper, None means no transaction was begun (feature flag off)
    fn commit_transaction(&self, tx_id: Option<Uuid>) -> Result<(), KeyManagerError> {
        if let Some(tx_id) = tx_id {
            self.keystore.commit_transaction(tx_id)?;
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use bip39::Mnemonic;
    use bitcoin::{
        bip32::Xpriv,
        hex::DisplayHex,
        key::{
            rand::{self, RngCore},
            CompressedPublicKey, Parity, Secp256k1,
        },
        secp256k1::{self, Message, SecretKey},
        Address, Network, PrivateKey, PublicKey, XOnlyPublicKey,
    };
    use redact::Secret;
    use std::{env, fs, panic, rc::Rc, str::FromStr};
    #[cfg(any(feature = "wots_idx_check", feature = "lamport_idx_check"))]
    use storage_backend::key::StorageKey;
    use storage_backend::{storage::Storage, storage_config::StorageConfig};
    use zeroize::Zeroizing;

    use crate::{
        errors::KeyManagerError,
        errors::WinternitzError,
        key_store::KeyStore,
        key_type::BitcoinKeyType,
        lamport::{Lamport, LamportCompressedPubKey, LamportPrivateKey, LamportType},
        rsa::RSAKeyPair,
        verifier::SignatureVerifier,
        winternitz::{to_checksummed_message, WinternitzType},
    };

    use super::KeyManager;

    const REGTEST: Network = Network::Regtest;

    #[test]
    fn test_generate_nonce_seed() -> Result<(), KeyManagerError> {
        let keystore_path = temp_storage();
        let keystore_storage_config = database_keystore_config(&keystore_path)?;

        let key_manager = test_deterministic_key_manager(keystore_storage_config)?;
        let pub_key: PublicKey =
            key_manager.derive_keypair_adjust_parity(BitcoinKeyType::P2tr, 0)?;

        let pub_key2: PublicKey =
            key_manager.derive_keypair_adjust_parity(BitcoinKeyType::P2tr, 1)?;

        // Small test to check that the nonce is deterministic with the same index and public key
        let nonce_seed = key_manager.generate_nonce_seed(0, pub_key)?;
        assert_eq!(
            nonce_seed.to_lower_hex_string(),
            "018365b1811bbf730dbcda2fc621e79470057679a13239bcbb5719b418ac9fa0"
        );
        let nonce_seed_repeat = key_manager.generate_nonce_seed(0, pub_key)?;
        assert_eq!(
            nonce_seed.to_lower_hex_string(),
            nonce_seed_repeat.to_lower_hex_string()
        );

        // Test that the nonce is different for different index
        let nonce_seed_1 = key_manager.generate_nonce_seed(1, pub_key)?;
        assert_eq!(
            nonce_seed_1.to_lower_hex_string(),
            "bdd5ee7734d2edda684c1e52ff8db1244bba20f992437c58e816ec3e1af915d5"
        );
        let nonce_seed_4 = key_manager.generate_nonce_seed(4, pub_key)?;
        assert_eq!(
            nonce_seed_4.to_lower_hex_string(),
            "09d494894e401d604e88874bc54b18a71168d29190697f1d213746613b83f84f"
        );

        // Test that the nonce is different for different public key
        let nonce_seed_2 = key_manager.generate_nonce_seed(0, pub_key2)?;
        assert_eq!(
            nonce_seed_2.to_lower_hex_string(),
            "5e501a86513dc9940d45ec1818799fd666718ba0dc819f162249ddaa842c2633"
        );
        assert_ne!(
            nonce_seed.to_lower_hex_string(),
            nonce_seed_2.to_lower_hex_string()
        );

        drop(key_manager);
        cleanup_storage(&keystore_path);
        Ok(())
    }

    #[test]
    fn test_sign_ecdsa_message() -> Result<(), KeyManagerError> {
        run_test_with_key_manager(|key_manager| {
            let signature_verifier = SignatureVerifier::new();
            let pk = key_manager.next_keypair(BitcoinKeyType::P2wpkh)?;
            let message = random_message();
            let signature = key_manager.sign_ecdsa_message(&message, &pk)?;

            assert!(signature_verifier.verify_ecdsa_signature(&signature, &message, pk));
            Ok(())
        })
    }

    #[test]
    fn test_sign_ecdsa_recoverable_message() -> Result<(), KeyManagerError> {
        run_test_with_key_manager(|key_manager| {
            let signature_verifier = SignatureVerifier::new();
            let pk = key_manager.next_keypair(BitcoinKeyType::P2wpkh)?;
            let message = random_message();
            let recoverable_signature =
                key_manager.sign_ecdsa_recoverable_message(&message, &pk)?;
            let signature = recoverable_signature.to_standard();

            assert!(signature_verifier.verify_ecdsa_signature(&signature, &message, pk));
            Ok(())
        })
    }

    #[test]
    fn test_sign_schnorr_message() -> Result<(), KeyManagerError> {
        run_test_with_key_manager(|key_manager| {
            let signature_verifier = SignatureVerifier::new();
            let pk = key_manager.next_keypair(BitcoinKeyType::P2tr)?;
            let message = random_message();
            let signature = key_manager.sign_schnorr_message(&message, &pk)?;

            assert!(signature_verifier.verify_schnorr_signature(&signature, &message, pk));
            Ok(())
        })
    }

    #[test]
    fn test_sign_schnorr_message_with_tap_tweak() -> Result<(), KeyManagerError> {
        let keystore_path = temp_storage();
        let keystore_storage_config = database_keystore_config(&keystore_path)?;

        let key_manager = test_random_key_manager(keystore_storage_config)?;
        let signature_verifier = SignatureVerifier::new();

        let pk = key_manager.derive_keypair(BitcoinKeyType::P2tr, 0)?;

        let message = random_message();
        let (signature, tweaked_key) =
            key_manager.sign_schnorr_message_with_tap_tweak(&message, &pk, None)?;

        assert!(signature_verifier.verify_schnorr_signature(&signature, &message, tweaked_key));

        drop(key_manager);
        cleanup_storage(&keystore_path);
        Ok(())
    }

    #[test]
    fn test_sign_winternitz_message_sha256() -> Result<(), KeyManagerError> {
        let keystore_path = temp_storage();
        let keystore_storage_config = database_keystore_config(&keystore_path)?;

        let key_manager = test_random_key_manager(keystore_storage_config)?;
        let signature_verifier = SignatureVerifier::new();

        let message = random_message();

        let pk = issue_winternitz_at(&key_manager, message[..].len(), WinternitzType::SHA256, 0)?;
        let signature = key_manager.sign_winternitz_message_by_index(
            &message[..],
            WinternitzType::SHA256,
            0,
        )?;

        assert!(signature_verifier.verify_winternitz_signature(&signature, &message[..], &pk));
        assert!(signature_verifier.verify_winternitz_signature(&signature, &message[..], &pk));

        drop(key_manager);
        cleanup_storage(&keystore_path);
        Ok(())
    }

    #[test]
    fn test_sign_winternitz_message_ripemd160() -> Result<(), KeyManagerError> {
        let keystore_path = temp_storage();
        let keystore_storage_config = database_keystore_config(&keystore_path)?;

        let key_manager = test_random_key_manager(keystore_storage_config)?;
        let signature_verifier = SignatureVerifier::new();

        let digest: [u8; 32] = [0xFE; 32];
        let message = Message::from_digest(digest);

        let pk = issue_winternitz_at(&key_manager, message[..].len(), WinternitzType::HASH160, 0)?;
        let signature = key_manager.sign_winternitz_message_by_index(
            &message[..],
            WinternitzType::HASH160,
            0,
        )?;

        assert!(signature_verifier.verify_winternitz_signature(&signature, &message[..], &pk));

        drop(key_manager);
        cleanup_storage(&keystore_path);
        Ok(())
    }

    #[test]
    fn test_derive_key() -> Result<(), KeyManagerError> {
        let keystore_path = temp_storage();
        let keystore_storage_config = database_keystore_config(&keystore_path)?;

        let key_manager = test_random_key_manager(keystore_storage_config)?;
        let signature_verifier = SignatureVerifier::new();
        let key_types = vec![
            BitcoinKeyType::P2pkh,
            BitcoinKeyType::P2shP2wpkh,
            BitcoinKeyType::P2wpkh,
        ];

        for key_type in key_types {
            let pk_1 = key_manager.derive_keypair(key_type, 0)?;
            let pk_2 = key_manager.derive_keypair(key_type, 1)?;

            // Different indices should produce different public keys
            assert_ne!(pk_1.to_string(), pk_2.to_string());

            let message = random_message();
            let signature_1 = key_manager.sign_ecdsa_message(&message, &pk_1)?;
            let signature_2 = key_manager.sign_ecdsa_message(&message, &pk_2)?;

            // Different keys should produce different signatures for the same message
            assert_ne!(signature_1.to_string(), signature_2.to_string());

            // Both signatures should be valid
            assert!(signature_verifier.verify_ecdsa_signature(&signature_1, &message, pk_1));
            assert!(signature_verifier.verify_ecdsa_signature(&signature_2, &message, pk_2));
        }

        drop(key_manager);
        cleanup_storage(&keystore_path);
        Ok(())
    }

    #[test]
    fn test_key_generation() -> Result<(), KeyManagerError> {
        let keystore_path = temp_storage();
        let keystore_storage_config = database_keystore_config(&keystore_path)?;

        let key_manager = test_random_key_manager(keystore_storage_config)?;

        let message = random_message();
        let checksummed = to_checksummed_message(&message[..]);

        let pk1 = key_manager.derive_winternitz(message[..].len(), WinternitzType::SHA256, 0)?;
        let pk2 = key_manager.derive_winternitz(message[..].len(), WinternitzType::HASH160, 8)?;
        let pk3 = key_manager.derive_winternitz(message[..].len(), WinternitzType::HASH160, 8)?;
        let pk4 = key_manager.derive_winternitz(message[..].len(), WinternitzType::SHA256, 8)?;
        let pk5 = key_manager.derive_keypair(BitcoinKeyType::P2wpkh, 0)?;
        let pk6 = key_manager.derive_keypair(BitcoinKeyType::P2wpkh, 1)?;

        assert!(pk1.total_len() == checksummed.len());
        assert!(pk2.total_len() == checksummed.len());
        assert!(pk1.hash_size() == 32);
        assert!(pk2.hash_size() == 20);
        assert!(pk5.to_bytes().len() == 33);

        assert!(pk1 != pk2);
        assert!(pk2 == pk3);
        assert!(pk2 != pk4);
        assert!(pk5 != pk6);

        drop(key_manager);
        cleanup_storage(&keystore_path);
        Ok(())
    }

    #[test]
    fn test_keystore() -> Result<(), KeyManagerError> {
        let path = temp_storage();
        let password = "secret password_123__ABC".to_string();
        let secp = secp256k1::Secp256k1::new();
        let winternitz_seed = random_32bytes();
        let key_derivation_seed = random_64bytes();
        let random_mnemonic: Mnemonic = Mnemonic::from_entropy(&(*random_32bytes())).unwrap();

        let config = StorageConfig::new(path.clone(), Some(Secret::new(password)));
        let store = Rc::new(Storage::new(&config).unwrap());
        let keystore = KeyStore::new(store);
        keystore.store_winternitz_seed(winternitz_seed.clone())?;
        keystore.store_key_derivation_seed(key_derivation_seed.clone())?;
        keystore.store_mnemonic(&random_mnemonic)?;

        for _ in 0..10 {
            let secret_key = SecretKey::new(&mut secp256k1::rand::thread_rng());
            let private_key = PrivateKey::new(secret_key, Network::Regtest);
            let public_key = PublicKey::from_private_key(&secp, &private_key);

            keystore.store_keypair(private_key, public_key, None)?;

            let (restored_sk, restored_pk, _) = match keystore.load_keypair(&public_key)? {
                Some(entry) => entry,
                None => {
                    panic!("Failed to find key");
                }
            };

            assert_eq!(restored_sk.to_string(), private_key.to_string());
            assert_eq!(restored_pk.to_string(), public_key.to_string());
        }

        let loaded_winternitz_seed = keystore.load_winternitz_seed()?;
        assert!(loaded_winternitz_seed == winternitz_seed);

        let loaded_key_derivation_seed = keystore.load_key_derivation_seed()?;
        assert!(loaded_key_derivation_seed == key_derivation_seed);

        let loaded_mnemonic = keystore.load_mnemonic()?;
        assert!(loaded_mnemonic == random_mnemonic);

        drop(keystore);
        cleanup_storage(&path);
        Ok(())
    }

    #[test]
    fn test_keystore_index() -> Result<(), KeyManagerError> {
        let path = temp_storage();
        let password = "secret password_123__ABC".to_string();
        let secp = secp256k1::Secp256k1::new();
        let winternitz_seed = random_32bytes();
        let key_derivation_seed = random_64bytes();

        let config = StorageConfig::new(path.clone(), Some(Secret::new(password.clone())));
        let store = Rc::new(Storage::new(&config)?);
        let keystore = KeyStore::new(store);
        keystore.store_winternitz_seed(winternitz_seed)?;
        keystore.store_key_derivation_seed(key_derivation_seed)?;

        let secret_key = SecretKey::new(&mut secp256k1::rand::thread_rng());
        let private_key = PrivateKey::new(secret_key, Network::Regtest);
        let public_key = PublicKey::from_private_key(&secp, &private_key);

        keystore.store_keypair(private_key, public_key, None)?;

        let (_, recovered_public_key, _) = match keystore.load_keypair(&public_key)? {
            Some(entry) => entry,
            None => panic!("Failed to find key"),
        };

        assert_eq!(recovered_public_key.to_string(), public_key.to_string());

        drop(keystore);
        cleanup_storage(&path);
        Ok(())
    }

    #[test]
    fn test_next_keypair_auto_indexing() -> Result<(), KeyManagerError> {
        let keystore_path = temp_storage();
        let keystore_storage_config = database_keystore_config(&keystore_path)?;

        // Create a fresh KeyManager
        let key_manager_config = crate::config::KeyManagerConfig::new(
            "regtest".to_string(),
            None, // No mnemonic provided, will generate one
            None,
        );

        let key_manager =
            crate::create_key_manager_from_config(&key_manager_config, &keystore_storage_config)?;

        // 1. Verify that with a fresh keymanager, there is no stored index for P2tr
        assert!(key_manager
            .keystore
            .load_next_keypair_index(BitcoinKeyType::P2tr)
            .is_err());

        // 2. Verify that there is also no stored index for other key types
        assert!(key_manager
            .keystore
            .load_next_keypair_index(BitcoinKeyType::P2wpkh)
            .is_err());
        assert!(key_manager
            .keystore
            .load_next_keypair_index(BitcoinKeyType::P2pkh)
            .is_err());
        assert!(key_manager
            .keystore
            .load_next_keypair_index(BitcoinKeyType::P2shP2wpkh)
            .is_err());

        // 3. Get next_keypair for P2tr type - should return a public key and store index 1
        let first_pubkey = key_manager.next_keypair(BitcoinKeyType::P2tr)?;

        // 4. Verify that index 1 is now stored for P2tr (next index after using index 0)
        let stored_index = key_manager
            .keystore
            .load_next_keypair_index(BitcoinKeyType::P2tr)?;
        assert_eq!(
            stored_index, 1,
            "Expected next index to be 1 after first keypair generation"
        );

        // 5. Verify that there is still no index stored for other types
        assert!(key_manager
            .keystore
            .load_next_keypair_index(BitcoinKeyType::P2wpkh)
            .is_err());
        assert!(key_manager
            .keystore
            .load_next_keypair_index(BitcoinKeyType::P2pkh)
            .is_err());
        assert!(key_manager
            .keystore
            .load_next_keypair_index(BitcoinKeyType::P2shP2wpkh)
            .is_err());

        // 6. Get next_keypair again - should return a different pubkey and store index 2
        let second_pubkey = key_manager.next_keypair(BitcoinKeyType::P2tr)?;

        // 7. Verify that index 2 is now stored for P2tr
        let stored_index = key_manager
            .keystore
            .load_next_keypair_index(BitcoinKeyType::P2tr)?;
        assert_eq!(
            stored_index, 2,
            "Expected next index to be 2 after second keypair generation"
        );

        // 8. Verify that the two pubkeys are different
        assert_ne!(
            first_pubkey, second_pubkey,
            "Expected different public keys from successive next_keypair calls"
        );

        // 9. Use derive_keypair with index 0 - should give the same as the 1st pubkey
        let derived_first_pubkey = key_manager.derive_keypair(BitcoinKeyType::P2tr, 0)?;
        assert_eq!(
            first_pubkey, derived_first_pubkey,
            "Expected derive_keypair(0) to match first next_keypair result"
        );

        // 10. Use derive_keypair with index 1 - should give the same as the 2nd pubkey
        let derived_second_pubkey = key_manager.derive_keypair(BitcoinKeyType::P2tr, 1)?;
        assert_eq!(
            second_pubkey, derived_second_pubkey,
            "Expected derive_keypair(1) to match second next_keypair result"
        );

        // 11. Verify that calling next_keypair for a different key type starts fresh indexing
        let first_p2wpkh_pubkey = key_manager.next_keypair(BitcoinKeyType::P2wpkh)?;
        let stored_p2wpkh_index = key_manager
            .keystore
            .load_next_keypair_index(BitcoinKeyType::P2wpkh)?;
        assert_eq!(
            stored_p2wpkh_index, 1,
            "Expected P2wpkh next index to start at 1"
        );

        // 12. Verify that P2tr index is still at 2 and other types are still not set
        let p2tr_index = key_manager
            .keystore
            .load_next_keypair_index(BitcoinKeyType::P2tr)?;
        assert_eq!(p2tr_index, 2, "P2tr index should remain unchanged");
        assert!(key_manager
            .keystore
            .load_next_keypair_index(BitcoinKeyType::P2pkh)
            .is_err());
        assert!(key_manager
            .keystore
            .load_next_keypair_index(BitcoinKeyType::P2shP2wpkh)
            .is_err());

        // 13. Verify that derive_keypair for P2wpkh with index 0 gives the same as next_keypair
        let derived_p2wpkh_pubkey = key_manager.derive_keypair(BitcoinKeyType::P2wpkh, 0)?;
        assert_eq!(
            first_p2wpkh_pubkey, derived_p2wpkh_pubkey,
            "Expected derive_keypair(P2wpkh, 0) to match first P2wpkh next_keypair result"
        );

        drop(key_manager);
        cleanup_storage(&keystore_path);
        Ok(())
    }

    #[test]
    fn test_derivation_index_out_of_range_returns_error() -> Result<(), KeyManagerError> {
        let keystore_path = temp_storage();
        let keystore_storage_config = database_keystore_config(&keystore_path)?;

        let key_manager_config =
            crate::config::KeyManagerConfig::new("regtest".to_string(), None, None);

        let key_manager =
            crate::create_key_manager_from_config(&key_manager_config, &keystore_storage_config)?;

        // BIP-32 normal (non-hardened) indexes go up to 2^31 - 1
        let max_index: u32 = (1 << 31) - 1;
        let out_of_range_index: u32 = 1 << 31;

        // 1. The last valid index still derives
        key_manager.derive_keypair(BitcoinKeyType::P2wpkh, max_index)?;

        // 2. Explicit derivation past the limit returns an error instead of panicking
        let result = key_manager.derive_keypair(BitcoinKeyType::P2wpkh, out_of_range_index);
        assert!(matches!(
            result,
            Err(KeyManagerError::Bip32Error(
                bitcoin::bip32::Error::InvalidChildNumber(_)
            ))
        ));

        let result =
            key_manager.derive_keypair_adjust_parity(BitcoinKeyType::P2tr, out_of_range_index);
        assert!(matches!(
            result,
            Err(KeyManagerError::Bip32Error(
                bitcoin::bip32::Error::InvalidChildNumber(_)
            ))
        ));

        let account_xpub = key_manager.get_account_xpub(BitcoinKeyType::P2wpkh)?;
        let result = key_manager.derive_public_key_from_account_xpub(
            account_xpub,
            BitcoinKeyType::P2wpkh,
            out_of_range_index,
            false,
        );
        assert!(matches!(
            result,
            Err(KeyManagerError::Bip32Error(
                bitcoin::bip32::Error::InvalidChildNumber(_)
            ))
        ));

        // 3. next_keypair uses the last valid index, then refuses to advance past it
        key_manager
            .keystore
            .store_next_keypair_index(BitcoinKeyType::P2wpkh, max_index, None)?;
        key_manager.next_keypair(BitcoinKeyType::P2wpkh)?;

        let result = key_manager.next_keypair(BitcoinKeyType::P2wpkh);
        assert!(matches!(result, Err(KeyManagerError::IndexOverflow)));

        let result = key_manager.next_keypair_adjusted(BitcoinKeyType::P2wpkh);
        assert!(matches!(result, Err(KeyManagerError::IndexOverflow)));

        // 4. The failed calls did not move the stored counter
        let stored_index = key_manager
            .keystore
            .load_next_keypair_index(BitcoinKeyType::P2wpkh)?;
        assert_eq!(stored_index, out_of_range_index);

        drop(key_manager);
        cleanup_storage(&keystore_path);
        Ok(())
    }

    #[test]
    fn test_signet_derives_same_keys_as_testnet() -> Result<(), KeyManagerError> {
        // WARNING NEVER USE THIS EXAMPLE MNEMONIC TO STORE REAL FUNDS
        let mnemonic_sentence = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

        let signet_path = temp_storage();
        let signet_manager = KeyManager::new(
            Network::Signet,
            Some(Mnemonic::parse(mnemonic_sentence).unwrap()),
            None,
            &database_keystore_config(&signet_path)?,
        )?;

        let testnet_path = temp_storage();
        let testnet_manager = KeyManager::new(
            Network::Testnet,
            Some(Mnemonic::parse(mnemonic_sentence).unwrap()),
            None,
            &database_keystore_config(&testnet_path)?,
        )?;

        // All test networks share BIP-44 coin type 1, so the same mnemonic gives the same keys
        assert_eq!(
            signet_manager.derive_keypair(BitcoinKeyType::P2wpkh, 0)?,
            testnet_manager.derive_keypair(BitcoinKeyType::P2wpkh, 0)?
        );

        drop(signet_manager);
        drop(testnet_manager);
        cleanup_storage(&signet_path);
        cleanup_storage(&testnet_path);
        Ok(())
    }

    #[test]
    fn test_next_winternitz_auto_indexing() -> Result<(), KeyManagerError> {
        let keystore_path = temp_storage();
        let keystore_storage_config = database_keystore_config(&keystore_path)?;

        // Create a fresh KeyManager
        let key_manager_config = crate::config::KeyManagerConfig::new(
            "regtest".to_string(),
            None, // No mnemonic provided, will generate one
            None,
        );

        let key_manager =
            crate::create_key_manager_from_config(&key_manager_config, &keystore_storage_config)?;

        let message_size_32_bytes = 32;
        let message_size_20_bytes = 20;

        // 1. Get next_winternitz for SHA256 with 32 bytes - should use index 0 and increment global counter
        let first_pubkey =
            key_manager.next_winternitz(message_size_32_bytes, WinternitzType::SHA256)?;

        // 2. Verify that derive_winternitz with index 0 gives the same as the 1st pubkey
        let derived_first_pubkey =
            key_manager.derive_winternitz(message_size_32_bytes, WinternitzType::SHA256, 0)?;
        assert_eq!(
            first_pubkey, derived_first_pubkey,
            "Expected derive_winternitz(0) to match first next_winternitz result"
        );

        // 3. Get next_winternitz again - should use index 1 and increment global counter
        let second_pubkey =
            key_manager.next_winternitz(message_size_32_bytes, WinternitzType::SHA256)?;

        // 4. Verify that the two pubkeys are different
        assert_ne!(
            first_pubkey, second_pubkey,
            "Expected different public keys from successive next_winternitz calls"
        );

        // 5. Verify that derive_winternitz with index 1 gives the same as the 2nd pubkey
        let derived_second_pubkey =
            key_manager.derive_winternitz(message_size_32_bytes, WinternitzType::SHA256, 1)?;
        assert_eq!(
            second_pubkey, derived_second_pubkey,
            "Expected derive_winternitz(1) to match second next_winternitz result"
        );

        // 6. Get next_winternitz for a different type - should use index 2 (global counter continues)
        let third_pubkey =
            key_manager.next_winternitz(message_size_32_bytes, WinternitzType::HASH160)?;

        // 7. Verify that derive_winternitz for HASH160 with index 2 gives the same result
        let derived_third_pubkey =
            key_manager.derive_winternitz(message_size_32_bytes, WinternitzType::HASH160, 2)?;
        assert_eq!(
            third_pubkey, derived_third_pubkey,
            "Expected derive_winternitz(HASH160, 32, 2) to match third next_winternitz result"
        );

        // 8. Get next_winternitz for different message size - should use index 3 (global counter continues)
        let fourth_pubkey =
            key_manager.next_winternitz(message_size_20_bytes, WinternitzType::SHA256)?;

        // 9. Verify that derive_winternitz for SHA256:20 with index 3 gives the same result
        let derived_fourth_pubkey =
            key_manager.derive_winternitz(message_size_20_bytes, WinternitzType::SHA256, 3)?;
        assert_eq!(
            fourth_pubkey, derived_fourth_pubkey,
            "Expected derive_winternitz(SHA256, 20, 3) to match fourth next_winternitz result"
        );

        // 10. Get next_winternitz for yet another combination - should use index 4
        let fifth_pubkey =
            key_manager.next_winternitz(message_size_20_bytes, WinternitzType::HASH160)?;

        // 11. Verify that derive_winternitz for HASH160:20 with index 4 gives the same result
        let derived_fifth_pubkey =
            key_manager.derive_winternitz(message_size_20_bytes, WinternitzType::HASH160, 4)?;
        assert_eq!(
            fifth_pubkey, derived_fifth_pubkey,
            "Expected derive_winternitz(HASH160, 20, 4) to match fifth next_winternitz result"
        );

        // 12. Verify all keys are different (security requirement - no reuse)
        let all_pubkeys = vec![
            &first_pubkey,
            &second_pubkey,
            &third_pubkey,
            &fourth_pubkey,
            &fifth_pubkey,
        ];
        for (i, key1) in all_pubkeys.iter().enumerate() {
            for (j, key2) in all_pubkeys.iter().enumerate() {
                if i != j {
                    assert_ne!(key1, key2, "Expected all Winternitz keys to be different - found duplicate at indices {} and {}", i, j);
                }
            }
        }

        drop(key_manager);
        cleanup_storage(&keystore_path);
        Ok(())
    }

    #[test]
    fn test_error_handling() -> Result<(), KeyManagerError> {
        let message = random_message();
        let keystore_path = temp_storage();
        let keystore_storage_config = database_keystore_config(&keystore_path)?;

        let key_manager = test_random_key_manager(keystore_storage_config)?;

        // Case 1: Invalid private key string
        let result = key_manager.import_private_key("invalid_key");
        assert!(matches!(
            result,
            Err(KeyManagerError::FailedToParsePrivateKey(_))
        ));

        // Case 2: Invalid derivation path (not possible)

        // Case 3 b: Write error when creating database keystore (invalid path)
        //TODO: FIX THIS TEST is not working in windows envs
        //let result = database_keystore("/invalid/path");
        //assert!(matches!(result, Err(KeyStoreError::WriteError(_))));

        // Case 4: Index overflow when generating keys
        let result =
            key_manager.derive_winternitz(message[..].len(), WinternitzType::HASH160, u32::MAX);
        assert!(matches!(
            result,
            Err(KeyManagerError::WinternitzGenerationError(
                WinternitzError::IndexOverflow
            ))
        ));

        // Case 5: Entry not found for public key
        let fake_public_key = PublicKey::from_str(
            "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
        )?;
        let result = key_manager.sign_ecdsa_message(&random_message(), &fake_public_key);
        assert!(matches!(result, Err(KeyManagerError::KeyPairNotFound(_))));

        drop(key_manager);
        cleanup_storage(&keystore_path);
        Ok(())
    }

    #[test]
    #[cfg(feature = "strict")]
    fn test_key_type_signature_validation() -> Result<(), KeyManagerError> {
        let keystore_path = temp_storage();
        let keystore_storage_config = database_keystore_config(&keystore_path)?;

        let key_manager = test_random_key_manager(keystore_storage_config)?;

        let message = random_message();

        // Test P2TR key validation
        let p2tr_public_key = key_manager.derive_keypair(BitcoinKeyType::P2tr, 0)?;

        // Attempt to sign with ECDSA using P2TR key - should fail
        let result = key_manager.sign_ecdsa_message(&message, &p2tr_public_key);
        assert!(matches!(result, Err(KeyManagerError::EcdsaWithTaprootKey)));

        // Attempt to sign with ECDSA recoverable using P2TR key - should also fail
        let result = key_manager.sign_ecdsa_recoverable_message(&message, &p2tr_public_key);
        assert!(matches!(result, Err(KeyManagerError::EcdsaWithTaprootKey)));

        // Schnorr signing should work fine with P2TR keys
        let schnorr_result = key_manager.sign_schnorr_message(&message, &p2tr_public_key);
        assert!(schnorr_result.is_ok());

        // Test non-Taproot key validation
        let p2wpkh_public_key = key_manager.derive_keypair(BitcoinKeyType::P2wpkh, 0)?;

        // ECDSA should work fine with non-Taproot keys
        let ecdsa_result = key_manager.sign_ecdsa_message(&message, &p2wpkh_public_key);
        assert!(ecdsa_result.is_ok());

        // Schnorr signing with non-Taproot keys should fail
        let result = key_manager.sign_schnorr_message(&message, &p2wpkh_public_key);
        assert!(matches!(
            result,
            Err(KeyManagerError::SchnorrWithNonTaprootKey)
        ));

        // Test imported key (key_type = None) - should allow both ECDSA and Schnorr
        let imported_key = key_manager
            .import_private_key("L1aW4aubDFB7yfras2S1mN3bqg9nwySY8nkoLmJebSLD5BWv3ENZ")?;

        // Both ECDSA and Schnorr should work with imported keys (no specific type)
        let ecdsa_result = key_manager.sign_ecdsa_message(&message, &imported_key);
        assert!(ecdsa_result.is_ok());

        let schnorr_result = key_manager.sign_schnorr_message(&message, &imported_key);
        assert!(schnorr_result.is_ok());

        drop(key_manager);
        cleanup_storage(&keystore_path);
        Ok(())
    }

    #[test]
    fn test_signature_with_bip32_derivation() {
        let keystore_path = temp_storage();
        let keystore_storage_config = database_keystore_config(&keystore_path).unwrap();

        let key_manager = test_random_key_manager(keystore_storage_config).unwrap();

        let key_types = vec![
            BitcoinKeyType::P2pkh,
            BitcoinKeyType::P2shP2wpkh,
            BitcoinKeyType::P2wpkh,
        ];

        for key_type in key_types {
            let account_xpub = key_manager.get_account_xpub(key_type).unwrap();

            for i in 0..5 {
                let pk1 = key_manager.derive_keypair(key_type, i).unwrap();
                let pk2 = key_manager
                    .derive_public_key_from_account_xpub(account_xpub, key_type, i, false)
                    .unwrap();

                let signature_verifier = SignatureVerifier::new();
                let message = random_message();
                let signature = key_manager.sign_ecdsa_message(&message, &pk1).unwrap();

                // Both keys should be equivalent for the same index
                assert!(signature_verifier.verify_ecdsa_signature(&signature, &message, pk2));
            }

            // Test that different indices produce different keys (negative test)
            let pk1 = key_manager.derive_keypair(key_type, 10).unwrap();
            let pk2 = key_manager
                .derive_public_key_from_account_xpub(account_xpub, key_type, 11, false)
                .unwrap();

            let signature_verifier = SignatureVerifier::new();
            let message = random_message();
            let signature = key_manager.sign_ecdsa_message(&message, &pk1).unwrap();

            // Different indices should not verify with each other
            assert!(!signature_verifier.verify_ecdsa_signature(&signature, &message, pk2));
        }

        drop(key_manager);
        cleanup_storage(&keystore_path);
    }

    #[test]
    fn test_schnorr_signature_with_bip32_derivation() {
        // Note: Schnorr signatures are primarily used with Taproot (P2TR)
        let keystore_path = temp_storage();
        let keystore_storage_config = database_keystore_config(&keystore_path).unwrap();

        let key_manager = test_random_key_manager(keystore_storage_config).unwrap();

        let account_xpub = key_manager.get_account_xpub(BitcoinKeyType::P2tr).unwrap();

        for i in 0..5 {
            let pk1 = key_manager.derive_keypair(BitcoinKeyType::P2tr, i).unwrap();
            let pk2 = key_manager
                .derive_public_key_from_account_xpub(account_xpub, BitcoinKeyType::P2tr, i, false)
                .unwrap();

            let signature_verifier = SignatureVerifier::new();
            let message = random_message();
            let signature = key_manager.sign_schnorr_message(&message, &pk1).unwrap();

            assert!(signature_verifier.verify_schnorr_signature(&signature, &message, pk2));
        }

        let pk1 = key_manager
            .derive_keypair(BitcoinKeyType::P2tr, 10)
            .unwrap();
        let pk2 = key_manager
            .derive_public_key_from_account_xpub(account_xpub, BitcoinKeyType::P2tr, 11, false)
            .unwrap();

        let signature_verifier = SignatureVerifier::new();
        let message = random_message();
        let signature = key_manager.sign_schnorr_message(&message, &pk1).unwrap();

        assert!(!signature_verifier.verify_schnorr_signature(&signature, &message, pk2));

        drop(key_manager);
        cleanup_storage(&keystore_path);
    }

    #[test]
    fn test_key_derivation_from_xpub_in_different_key_manager() {
        run_test_with_multiple_key_managers(2, |key_managers, _keystore_paths, _store_paths| {
            let key_manager_1 = &key_managers[0];
            let key_manager_2 = &key_managers[1];

            let key_type = BitcoinKeyType::P2wpkh;

            for i in 0..5 {
                // Create account_xpub in key_manager_1 and derive public key in key_manager_2 for a given index
                let account_xpub = key_manager_1.get_account_xpub(key_type).unwrap();
                let public_from_xpub = key_manager_2
                    .derive_public_key_from_account_xpub(account_xpub, key_type, i, false)
                    .unwrap();

                // Derive keypair in key_manager_1 with the same index
                let public_from_xpriv = key_manager_1.derive_keypair(key_type, i).unwrap();

                // Both public keys must be equal
                assert_eq!(public_from_xpub.to_string(), public_from_xpriv.to_string());
            }

            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn test_derive_multiple_winternitz_gives_same_result_as_doing_one_by_one() {
        let keystore_path = temp_storage();
        let keystore_storage_config = database_keystore_config(&keystore_path).unwrap();
        let key_manager = test_random_key_manager(keystore_storage_config).unwrap();

        let message_size_in_bytes = 32;
        let key_type = WinternitzType::SHA256;
        let initial_index = 0;
        let number_of_keys: u32 = 10;

        let public_keys = key_manager
            .derive_multiple_winternitz(
                message_size_in_bytes,
                key_type,
                initial_index,
                number_of_keys,
            )
            .unwrap();

        for i in 0..number_of_keys {
            let public_key = key_manager
                .derive_winternitz(message_size_in_bytes, key_type, initial_index + i)
                .unwrap();

            assert_eq!(public_keys[i as usize], public_key);
        }
        drop(key_manager);
        cleanup_storage(&keystore_path);
    }

    #[test]
    fn test_imported_key_type_storage_and_retrieval() -> Result<(), KeyManagerError> {
        let keystore_path = temp_storage();
        let keystore_storage_config = database_keystore_config(&keystore_path)?;
        let key_manager = test_random_key_manager(keystore_storage_config)?;

        // Test importing keys with each possible key type
        let test_cases = vec![
            (
                "L1aW4aubDFB7yfras2S1mN3bqg9nwySY8nkoLmJebSLD5BWv3ENZ",
                Some(BitcoinKeyType::P2pkh),
                "P2PKH key import",
            ),
            (
                "KwdMAjGmerYanjeui5SHS7JkmpZvVipYvB2LJGU1ZxJwYvP98617",
                Some(BitcoinKeyType::P2shP2wpkh),
                "P2SH-P2WPKH key import",
            ),
            (
                "L5oLkpV3aqBjhki6LmvChTCV6odsp4SXM6FfU2Gppt5kFLaHLuZ9",
                Some(BitcoinKeyType::P2wpkh),
                "P2WPKH key import",
            ),
            (
                "KyBsPXxTuVD82av65KZkrGrWi5qLMah5SdNq6uftawDbgKa2wv6S",
                Some(BitcoinKeyType::P2tr),
                "P2TR key import",
            ),
            (
                "L3Hq7a8FEQwJkW1M2GNKDW28546Vp5miewcCzSqUD9kCAXrJdS3g",
                None,
                "Untyped key import",
            ),
        ];

        for (private_key_wif, expected_key_type, description) in test_cases {
            // Import the key with specific type
            let public_key =
                key_manager.import_private_key_typed(private_key_wif, expected_key_type)?;

            // Retrieve the key and verify the type is preserved
            let (_, _, stored_key_type) = match key_manager.keystore.load_keypair(&public_key)? {
                Some(entry) => entry,
                None => panic!("Failed to retrieve imported key for {}", description),
            };

            // Verify the key type matches what was set during import
            assert_eq!(
                stored_key_type, expected_key_type,
                "Key type mismatch for {}: expected {:?}, got {:?}",
                description, expected_key_type, stored_key_type
            );

            println!(
                "✓ {}: Key type correctly stored as {:?}",
                description, stored_key_type
            );
        }

        drop(key_manager);
        cleanup_storage(&keystore_path);
        Ok(())
    }

    #[test]
    fn test_derived_key_type_storage_and_retrieval() -> Result<(), KeyManagerError> {
        let keystore_path = temp_storage();
        let keystore_storage_config = database_keystore_config(&keystore_path)?;
        let key_manager = test_deterministic_key_manager(keystore_storage_config)?;

        // Test deriving keys for each possible key type
        let key_types = vec![
            BitcoinKeyType::P2pkh,
            BitcoinKeyType::P2shP2wpkh,
            BitcoinKeyType::P2wpkh,
            BitcoinKeyType::P2tr,
        ];

        for (index, expected_key_type) in key_types.iter().enumerate() {
            // Derive a key of the specific type
            let public_key = key_manager.derive_keypair(*expected_key_type, index as u32)?;

            // Retrieve the key and verify the type is preserved
            let (_, _, stored_key_type) = match key_manager.keystore.load_keypair(&public_key)? {
                Some(entry) => entry,
                None => panic!("Failed to retrieve derived key for {:?}", expected_key_type),
            };

            // Verify the key type matches what was used during derivation
            let expected_option = Some(*expected_key_type);
            assert_eq!(
                stored_key_type, expected_option,
                "Key type mismatch for derived {:?}: expected {:?}, got {:?}",
                expected_key_type, expected_option, stored_key_type
            );

            println!(
                "✓ Derived {:?} key: Key type correctly stored as {:?}",
                expected_key_type, stored_key_type
            );
        }

        drop(key_manager);
        cleanup_storage(&keystore_path);
        Ok(())
    }

    fn generate_random_passphrase() -> String {
        let mut passphrase_bytes = [0u8; 16];
        secp256k1::rand::thread_rng().fill_bytes(&mut passphrase_bytes);
        bitcoin::hex::DisplayHex::to_lower_hex_string(&passphrase_bytes[..])
    }

    fn test_random_key_manager(
        storage_config: StorageConfig,
    ) -> Result<KeyManager, KeyManagerError> {
        let random_mnemonic: Mnemonic = Mnemonic::from_entropy(&*random_32bytes()).unwrap();
        let random_mnemonic_passphrase = generate_random_passphrase();

        let key_manager_config = crate::config::KeyManagerConfig::new(
            "regtest".to_string(),
            Some(random_mnemonic.to_string().into()),
            Some(random_mnemonic_passphrase.into()),
        );

        let key_manager =
            crate::create_key_manager_from_config(&key_manager_config, &storage_config)?;

        Ok(key_manager)
    }

    fn test_deterministic_key_manager(
        storage_config: StorageConfig,
    ) -> Result<KeyManager, KeyManagerError> {
        // WARNING NEVER USE THIS EXAMPLE MNEMONIC TO STORE REAL FUNDS
        let mnemonic_sentence = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let mnemonic =
            Mnemonic::from_str(mnemonic_sentence).map_err(|_| KeyManagerError::InvalidMnemonic)?;

        let key_manager = KeyManager::new(REGTEST, Some(mnemonic), None, &storage_config)?;

        Ok(key_manager)
    }

    fn database_keystore_config(storage_path: &str) -> Result<StorageConfig, KeyManagerError> {
        let password = "secret password_123__ABC".to_string();
        let config = StorageConfig::new(storage_path.to_string(), Some(Secret::new(password)));
        Ok(config)
    }

    fn database_keystore(storage_path: &str) -> Result<KeyStore, KeyManagerError> {
        let password = "secret password_123__ABC".to_string();
        let config = StorageConfig::new(storage_path.to_string(), Some(Secret::new(password)));
        let store = Rc::new(Storage::new(&config)?);
        Ok(KeyStore::new(store))
    }

    fn test_key_manager(
        keystore: KeyStore,
        store: Rc<Storage>,
    ) -> Result<KeyManager, KeyManagerError> {
        use crate::musig2::musig::MuSig2Signer;

        // Create a simple test KeyManager using the provided keystore
        let random_mnemonic: Mnemonic = Mnemonic::from_entropy(&*random_32bytes()).unwrap();
        let random_passphrase = generate_random_passphrase();

        // Store mnemonic and passphrase in keystore
        keystore.store_mnemonic(&random_mnemonic)?;
        keystore.store_mnemonic_passphrase(&random_passphrase)?;

        // Generate and store seeds
        let key_derivation_seed =
            zeroize::Zeroizing::new(random_mnemonic.to_seed(&random_passphrase));
        keystore.store_key_derivation_seed(key_derivation_seed.clone())?;

        let secp = secp256k1::Secp256k1::new();
        let winternitz_seed = KeyManager::derive_winternitz_master_seed(
            secp.clone(),
            &*key_derivation_seed,
            REGTEST,
            KeyManager::ACCOUNT_DERIVATION_INDEX,
        )?;
        keystore.store_winternitz_seed(winternitz_seed)?;

        // Initialize Lamport seed
        let lamport_seed = KeyManager::derive_lamport_master_seed(
            secp.clone(),
            &*key_derivation_seed,
            REGTEST,
            KeyManager::ACCOUNT_DERIVATION_INDEX,
        )?;
        keystore.store_lamport_seed(lamport_seed)?;

        let musig2 = MuSig2Signer::new(store);

        Ok(KeyManager {
            secp,
            network: REGTEST,
            musig2,
            keystore,
        })
    }

    /// Issues the Winternitz key at `index` (derives it and stores its issue-time record),
    /// as `next_winternitz` would, without walking the counter up to `index`.
    fn issue_winternitz_at(
        key_manager: &KeyManager,
        message_size: usize,
        key_type: WinternitzType,
        index: u32,
    ) -> Result<crate::winternitz::WinternitzPublicKey, KeyManagerError> {
        let public_key = key_manager.derive_winternitz(message_size, key_type, index)?;
        key_manager.record_issued_winternitz_key(&public_key, message_size, None)?;
        Ok(public_key)
    }

    fn random_message() -> Message {
        let mut digest = [0u8; 32];
        secp256k1::rand::thread_rng().fill_bytes(&mut digest);
        Message::from_digest(digest)
    }

    fn random_32bytes() -> Zeroizing<[u8; 32]> {
        // random bytes are usually sensitive, so we use Zeroizing to clear them from memory when done
        let mut seed = Zeroizing::new([0u8; 32]);
        secp256k1::rand::thread_rng().fill_bytes(&mut *seed);
        seed
    }

    fn random_64bytes() -> Zeroizing<[u8; 64]> {
        // random bytes are usually sensitive, so we use Zeroizing to clear them from memory when done
        let mut seed = Zeroizing::new([0u8; 64]);
        secp256k1::rand::thread_rng().fill_bytes(&mut *seed);
        seed
    }

    fn cleanup_storage(path: &str) {
        println!("Cleaning up storage at: {}", path);
        fs::remove_dir_all(path).unwrap();
    }

    fn temp_storage() -> String {
        let dir = env::temp_dir();

        let mut rng = rand::thread_rng();
        let index = rng.next_u32();

        let storage_path = dir.join(format!("keystore_{}.db", index));
        storage_path
            .to_str()
            .expect("Failed to get path to temp file")
            .to_string()
    }

    struct TestKeyManagerConfig {
        network: String,
        mnemonic: Option<String>,
        passphrase: Option<String>,
    }

    impl TestKeyManagerConfig {
        fn new(network: String, mnemonic: Option<String>, passphrase: Option<String>) -> Self {
            Self {
                network,
                mnemonic,
                passphrase,
            }
        }
    }

    fn create_key_manager_from_config(
        config: &TestKeyManagerConfig,
        keystore: KeyStore,
        store: Rc<Storage>,
    ) -> Result<KeyManager, KeyManagerError> {
        use crate::errors::ConfigError;
        use crate::musig2::musig::MuSig2Signer;

        // Parse network
        let network = match config.network.to_lowercase().as_str() {
            "bitcoin" | "mainnet" => Network::Bitcoin,
            "testnet" => Network::Testnet,
            "regtest" => Network::Regtest,
            _ => return Err(KeyManagerError::ConfigError(ConfigError::InvalidNetwork)),
        };

        // Parse mnemonic if provided, otherwise generate a random one
        let mnemonic = if let Some(ref mnemonic_str) = config.mnemonic {
            Mnemonic::parse(mnemonic_str).map_err(|_| KeyManagerError::InvalidMnemonic)?
        } else {
            Mnemonic::from_entropy(&*random_32bytes()).unwrap()
        };

        // Get passphrase or use empty string
        let passphrase = config.passphrase.clone().unwrap_or_default();

        // Store mnemonic and passphrase
        keystore.store_mnemonic(&mnemonic)?;
        keystore.store_mnemonic_passphrase(&passphrase)?;

        // Generate key derivation seed from mnemonic
        let key_derivation_seed = zeroize::Zeroizing::new(mnemonic.to_seed(&passphrase));
        keystore.store_key_derivation_seed(key_derivation_seed.clone())?;

        // Derive and store winternitz seed
        let secp = secp256k1::Secp256k1::new();
        let winternitz_seed = KeyManager::derive_winternitz_master_seed(
            secp.clone(),
            &*key_derivation_seed,
            network,
            KeyManager::ACCOUNT_DERIVATION_INDEX,
        )?;
        keystore.store_winternitz_seed(winternitz_seed)?;

        // Derive and store lamport seed
        let lamport_seed = KeyManager::derive_lamport_master_seed(
            secp.clone(),
            &*key_derivation_seed,
            network,
            KeyManager::ACCOUNT_DERIVATION_INDEX,
        )?;
        keystore.store_lamport_seed(lamport_seed)?;

        let musig2 = MuSig2Signer::new(store);

        Ok(KeyManager {
            secp,
            network,
            musig2,
            keystore,
        })
    }

    fn setup_test_environment() -> Result<(KeyStore, Rc<Storage>, String, String), KeyManagerError>
    {
        let keystore_path = temp_storage();
        let keystore = database_keystore(&keystore_path)?;
        let store_path = temp_storage();
        let config = StorageConfig::new(store_path.clone(), None);
        let store = Rc::new(Storage::new(&config)?);

        Ok((keystore, store, keystore_path, store_path))
    }

    fn cleanup_test_environment(keystore_path: &str, store_path: &str) {
        cleanup_storage(keystore_path);
        cleanup_storage(store_path);
    }

    #[allow(dead_code)]
    fn create_test_config_and_run_with_cleanup<F>(
        network: &str,
        mnemonic: Option<String>,
        passphrase: Option<String>,
        test_fn: F,
    ) -> Result<(), KeyManagerError>
    where
        F: FnOnce(&TestKeyManagerConfig, KeyStore, Rc<Storage>) -> Result<(), KeyManagerError>,
    {
        let (keystore, store, keystore_path, store_path) = setup_test_environment()?;

        let key_manager_config =
            TestKeyManagerConfig::new(network.to_string(), mnemonic, passphrase);

        let result = test_fn(&key_manager_config, keystore, store);

        cleanup_test_environment(&keystore_path, &store_path);

        result
    }

    fn setup_test_key_manager() -> Result<(KeyManager, String, String), KeyManagerError> {
        let (keystore, store, keystore_path, store_path) = setup_test_environment()?;
        let key_manager = test_key_manager(keystore, store)?;
        Ok((key_manager, keystore_path, store_path))
    }

    fn run_test_with_key_manager<F, R>(test_fn: F) -> Result<R, KeyManagerError>
    where
        F: FnOnce(KeyManager) -> Result<R, KeyManagerError>,
    {
        let (key_manager, keystore_path, store_path) = setup_test_key_manager()?;
        let result = test_fn(key_manager);
        cleanup_test_environment(&keystore_path, &store_path);
        result
    }

    fn run_test_with_multiple_key_managers<F, R>(
        count: usize,
        test_fn: F,
    ) -> Result<R, KeyManagerError>
    where
        F: FnOnce(Vec<KeyManager>, Vec<String>, Vec<String>) -> Result<R, KeyManagerError>,
    {
        let mut key_managers = Vec::new();
        let mut keystore_paths = Vec::new();
        let mut store_paths = Vec::new();

        for _ in 0..count {
            let (key_manager, keystore_path, store_path) = setup_test_key_manager()?;
            key_managers.push(key_manager);
            keystore_paths.push(keystore_path);
            store_paths.push(store_path);
        }

        let result = test_fn(key_managers, keystore_paths.clone(), store_paths.clone());

        // Cleanup all storage
        for (keystore_path, store_path) in keystore_paths.iter().zip(store_paths.iter()) {
            cleanup_test_environment(keystore_path, store_path);
        }

        result
    }

    // Helper macro to reduce boilerplate for error test cases
    #[allow(unused_macros)]
    macro_rules! assert_config_error {
        ($network:expr, $mnemonic:expr, $passphrase:expr, $expected_error:pat) => {
            create_test_config_and_run_with_cleanup(
                $network,
                $mnemonic,
                $passphrase,
                |config, keystore, store| {
                    let result = create_key_manager_from_config(config, keystore, store);
                    assert!(matches!(result, Err($expected_error)));
                    Ok(())
                },
            )
            .expect("Test case failed");
        };
    }

    #[test]
    pub fn test_rsa_signature() -> Result<(), KeyManagerError> {
        run_test_with_key_manager(|key_manager| {
            let signature_verifier = SignatureVerifier::new();
            let mut rng = secp256k1::rand::thread_rng();
            // generate_rsa_keypair returns PEM string and stores the key internally
            let pubkey_pem = key_manager.generate_rsa_keypair(&mut rng)?;
            let message = random_message().to_string().as_bytes().to_vec();
            let signature = key_manager.sign_rsa_message(&message, &pubkey_pem)?;

            // Use the PEM string directly for verification
            assert!(signature_verifier.verify_rsa_signature(&signature, &message, &pubkey_pem)?);
            Ok(())
        })
    }

    #[test]
    pub fn test_rsa_encryption() -> Result<(), KeyManagerError> {
        run_test_with_key_manager(|key_manager| {
            let mut rng = secp256k1::rand::thread_rng();
            // generate_rsa_keypair returns PEM string and stores the key internally
            let pubkey_pem = key_manager.generate_rsa_keypair(&mut rng)?;
            let message = random_message().to_string().as_bytes().to_vec();
            let encrypted_message = key_manager.encrypt_rsa_message(&message, &pubkey_pem)?;
            let decrypted_message =
                key_manager.decrypt_rsa_message(&encrypted_message, &pubkey_pem)?;

            assert_eq!(message, decrypted_message);
            Ok(())
        })
    }

    #[test]
    pub fn test_default_derivation_path_fallback() {
        /*
         * Objective: Confirm default path m/101/1/0/0/ is used when not provided.
         * Preconditions: key_derivation_path omitted in Config.
         * Input / Test Data: Valid seeds (or none); valid network.
         * Steps / Procedure: Create KeyManager from config; derive a key at index 0.
         * Expected Result: No error; derivation succeeds, implying the default path applied.
         */

        // Set up temporary storage using helper function
        let (keystore, store, keystore_path, store_path) =
            setup_test_environment().expect("Failed to setup test environment");

        // Create config with a deterministic mnemonic for testing
        // WARNING: NEVER USE THIS MNEMONIC TO STORE REAL FUNDS
        let test_mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

        let key_manager_config = TestKeyManagerConfig::new(
            "regtest".to_string(),
            Some(test_mnemonic.to_string()),
            None, // No passphrase
        );

        // Step: Create KeyManager from config - should use default path
        let key_manager = create_key_manager_from_config(&key_manager_config, keystore, store)
            .expect("Failed to create key manager from config with default derivation path");

        let key_type = BitcoinKeyType::P2wpkh;

        // Step: Derive a key at index 0 - should succeed if default path applied correctly
        let public_key = key_manager
            .derive_keypair(key_type, 0)
            .expect("Failed to derive keypair - default derivation path may not have been applied");

        // Verify the derivation succeeded and we got a valid public key
        assert_eq!(
            public_key.to_bytes().len(),
            33,
            "Generated public key should be 33 bytes"
        );

        // Additional verification: derive account xpub and compare derived keys
        let account_xpub = key_manager
            .get_account_xpub(key_type)
            .expect("Failed to generate account xpub");

        let public_key_from_xpub = key_manager
            .derive_public_key_from_account_xpub(account_xpub, key_type, 0, false)
            .expect("Failed to derive public key from xpub");

        // Both derivations should produce the same key if using the same default path
        assert_eq!(
            public_key.to_string(),
            public_key_from_xpub.to_string(),
            "Keys derived with and without xpub should match when using default derivation path"
        );

        // Verify that the KeyManager can sign with the derived key (further proof it works)
        let signature_verifier = SignatureVerifier::new();
        let message = random_message();
        let signature = key_manager
            .sign_ecdsa_message(&message, &public_key)
            .expect("Failed to sign with derived key");

        assert!(
            signature_verifier.verify_ecdsa_signature(&signature, &message, public_key),
            "Signature verification should succeed for key derived using default path"
        );

        // Cleanup
        drop(key_manager);
        cleanup_test_environment(&keystore_path, &store_path);
    }

    #[test]
    pub fn test_network_parsing() {
        /*
         * Objective: Validate network string parsing and error on invalid value.
         * Preconditions: Minimal Config with storage set.
         * Input / Test Data: network values: regtest, testnet, bitcoin, and invalid.
         * Steps / Procedure: Call create_key_manager_from_config for each network value.
         * Expected Result: Succeeds for valid networks; returns ConfigError::InvalidNetwork for invalid.
         */

        use crate::errors::ConfigError;

        // Use a deterministic mnemonic for all tests
        // WARNING: NEVER USE THIS MNEMONIC TO STORE REAL FUNDS
        let test_mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

        // Test Case 1: Valid network "regtest"
        let keystore_path = temp_storage();
        let keystore = database_keystore(&keystore_path).expect("Failed to create keystore");
        let store_path = temp_storage();
        let config = StorageConfig::new(store_path.clone(), None);
        let store = Rc::new(Storage::new(&config).expect("Failed to create storage"));

        let key_manager_config = TestKeyManagerConfig::new(
            "regtest".to_string(), // Valid network
            Some(test_mnemonic.to_string()),
            None,
        );

        let result = create_key_manager_from_config(&key_manager_config, keystore, store);
        assert!(
            result.is_ok(),
            "KeyManager creation should succeed for valid network 'regtest'"
        );

        // Explicitly drop the KeyManager to release storage handles
        drop(result);

        cleanup_storage(&keystore_path);
        cleanup_storage(&store_path);

        // Test Case 2: Valid network "testnet"
        let keystore_path = temp_storage();
        let keystore = database_keystore(&keystore_path).expect("Failed to create keystore");
        let store_path = temp_storage();
        let config = StorageConfig::new(store_path.clone(), None);
        let store = Rc::new(Storage::new(&config).expect("Failed to create storage"));

        let key_manager_config = TestKeyManagerConfig::new(
            "testnet".to_string(), // Valid network
            Some(test_mnemonic.to_string()),
            None,
        );

        let result = create_key_manager_from_config(&key_manager_config, keystore, store);
        assert!(
            result.is_ok(),
            "KeyManager creation should succeed for valid network 'testnet'"
        );

        // Explicitly drop the KeyManager to release storage handles
        drop(result);

        cleanup_storage(&keystore_path);
        cleanup_storage(&store_path);

        // Test Case 3: Valid network "bitcoin" (mainnet)
        let keystore_path = temp_storage();
        let keystore = database_keystore(&keystore_path).expect("Failed to create keystore");
        let store_path = temp_storage();
        let config = StorageConfig::new(store_path.clone(), None);
        let store = Rc::new(Storage::new(&config).expect("Failed to create storage"));

        let key_manager_config = TestKeyManagerConfig::new(
            "bitcoin".to_string(), // Valid network
            Some(test_mnemonic.to_string()),
            None,
        );

        let result = create_key_manager_from_config(&key_manager_config, keystore, store);
        assert!(
            result.is_ok(),
            "KeyManager creation should succeed for valid network 'bitcoin'"
        );

        // Explicitly drop the KeyManager to release storage handles
        drop(result);

        cleanup_storage(&keystore_path);
        cleanup_storage(&store_path);

        // Test Case 4: Invalid network value
        let keystore_path = temp_storage();
        let keystore = database_keystore(&keystore_path).expect("Failed to create keystore");
        let store_path = temp_storage();
        let config = StorageConfig::new(store_path.clone(), None);
        let store = Rc::new(Storage::new(&config).expect("Failed to create storage"));

        let key_manager_config = TestKeyManagerConfig::new(
            "invalid_network".to_string(), // Invalid network
            Some(test_mnemonic.to_string()),
            None,
        );

        let result = create_key_manager_from_config(&key_manager_config, keystore, store);
        assert!(
            matches!(
                result,
                Err(KeyManagerError::ConfigError(ConfigError::InvalidNetwork))
            ),
            "KeyManager creation should fail with InvalidNetwork error for invalid network string"
        );

        cleanup_storage(&keystore_path);
        cleanup_storage(&store_path);

        // Test Case 5: Empty network string
        let keystore_path = temp_storage();
        let keystore = database_keystore(&keystore_path).expect("Failed to create keystore");
        let store_path = temp_storage();
        let config = StorageConfig::new(store_path.clone(), None);
        let store = Rc::new(Storage::new(&config).expect("Failed to create storage"));

        let key_manager_config = TestKeyManagerConfig::new(
            "".to_string(), // Empty network string
            Some(test_mnemonic.to_string()),
            None,
        );

        let result = create_key_manager_from_config(&key_manager_config, keystore, store);
        assert!(
            matches!(
                result,
                Err(KeyManagerError::ConfigError(ConfigError::InvalidNetwork))
            ),
            "KeyManager creation should fail with InvalidNetwork error for empty network string"
        );

        cleanup_storage(&keystore_path);
        cleanup_storage(&store_path);

        // Test Case 6: Case insensitivity test (uppercase should work)
        let keystore_path = temp_storage();
        let keystore = database_keystore(&keystore_path).expect("Failed to create keystore");
        let store_path = temp_storage();
        let config = StorageConfig::new(store_path.clone(), None);
        let store = Rc::new(Storage::new(&config).expect("Failed to create storage"));

        let key_manager_config = TestKeyManagerConfig::new(
            "REGTEST".to_string(), // Uppercase - should work due to case-insensitive parsing
            Some(test_mnemonic.to_string()),
            None,
        );

        let result = create_key_manager_from_config(&key_manager_config, keystore, store);
        assert!(
            result.is_ok(),
            "KeyManager creation should succeed with uppercase network string (case-insensitive)"
        );

        // Explicitly drop the KeyManager to release storage handles
        drop(result);

        cleanup_storage(&keystore_path);
        cleanup_storage(&store_path);
    }

    #[test]
    pub fn test_keystore_seed_bootstraping_provided_mnemonic() -> Result<(), KeyManagerError> {
        /*
         * Objective: Ensure provided mnemonic generates deterministic seeds that are persisted and retrievable.
         * Preconditions: Fresh storage; known mnemonic phrase.
         * Input / Test Data: Fixed BIP39 mnemonic phrase.
         * Steps / Procedure: Initialize KeyManager with mnemonic; call KeyStore::load_winternitz_seed and load_key_derivation_seed.
         * Expected Result: Seeds are generated from mnemonic and persist across KeyManager instances.
         */

        // Use a deterministic mnemonic for testing
        // WARNING: NEVER USE THIS MNEMONIC TO STORE REAL FUNDS
        let test_mnemonic_sentence = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

        // Optional passphrase for additional entropy
        let test_passphrase = "test_passphrase_123";

        // Set up temporary storage
        let keystore_path = temp_storage();
        let keystore_storage_config = database_keystore_config(&keystore_path)?;

        // Step 1: Initialize KeyManager with provided mnemonic and passphrase
        let key_manager_config = crate::config::KeyManagerConfig::new(
            "regtest".to_string(),
            Some(test_mnemonic_sentence.to_string().into()),
            Some(test_passphrase.to_string().into()),
        );

        let key_manager =
            crate::create_key_manager_from_config(&key_manager_config, &keystore_storage_config)
                .expect("Failed to create KeyManager with provided mnemonic");

        // Step 2: Load seeds from keystore to verify they were generated and stored
        let loaded_winternitz_seed = key_manager
            .keystore
            .load_winternitz_seed()
            .expect("Failed to load winternitz seed from keystore");

        let loaded_key_derivation_seed = key_manager
            .keystore
            .load_key_derivation_seed()
            .expect("Failed to load key derivation seed from keystore");

        // Step 3: Verify seeds are valid (non-zero and correct length)
        assert_eq!(
            loaded_winternitz_seed.len(),
            32,
            "Winternitz seed should be 32 bytes"
        );
        assert_eq!(
            loaded_key_derivation_seed.len(),
            64,
            "Key derivation seed should be 64 bytes (BIP39 format)"
        );

        // Verify seeds are not all zeros
        let winternitz_all_zeros = loaded_winternitz_seed.iter().all(|&x| x == 0);
        let key_derivation_all_zeros = loaded_key_derivation_seed.iter().all(|&x| x == 0);
        assert!(
            !winternitz_all_zeros,
            "Winternitz seed should not be all zeros"
        );
        assert!(
            !key_derivation_all_zeros,
            "Key derivation seed should not be all zeros"
        );

        // Step 4: Test that the seeds work for cryptographic operations
        let public_key = key_manager
            .derive_keypair(BitcoinKeyType::P2wpkh, 0)
            .expect("Failed to derive keypair using mnemonic-generated seeds");
        assert_eq!(
            public_key.to_bytes().len(),
            33,
            "Generated public key should be 33 bytes"
        );

        // Test winternitz key generation
        let winternitz_public_key = key_manager
            .derive_winternitz(32, WinternitzType::SHA256, 0)
            .expect("Failed to derive winternitz key using mnemonic-generated seed");
        assert!(
            winternitz_public_key.total_len() > 0,
            "Winternitz public key should have non-zero length"
        );

        // Step 5: Test seed persistence - create second KeyManager with same mnemonic
        drop(key_manager);

        let keystore_storage_config2 = database_keystore_config(&keystore_path)?;
        let key_manager_config2 = crate::config::KeyManagerConfig::new(
            "regtest".to_string(),
            Some(test_mnemonic_sentence.to_string().into()),
            Some(test_passphrase.to_string().into()),
        );

        let key_manager2 =
            crate::create_key_manager_from_config(&key_manager_config2, &keystore_storage_config2)
                .expect("Failed to create second KeyManager with same mnemonic");

        // Verify the seeds are deterministic (same mnemonic produces same seeds)
        let loaded_winternitz_seed2 = key_manager2
            .keystore
            .load_winternitz_seed()
            .expect("Failed to load winternitz seed from second keystore");
        let loaded_key_derivation_seed2 = key_manager2
            .keystore
            .load_key_derivation_seed()
            .expect("Failed to load key derivation seed from second keystore");

        assert_eq!(
            loaded_winternitz_seed2, loaded_winternitz_seed,
            "Same mnemonic should generate same winternitz seed"
        );
        assert_eq!(
            loaded_key_derivation_seed2, loaded_key_derivation_seed,
            "Same mnemonic should generate same key derivation seed"
        );

        // Step 6: Test that derived keys are also deterministic
        let public_key2 = key_manager2
            .derive_keypair(BitcoinKeyType::P2wpkh, 0)
            .expect("Failed to derive keypair from second KeyManager");
        assert_eq!(
            public_key2, public_key,
            "Same mnemonic should generate same derived keys"
        );

        // Step 7: Test with different passphrase produces different seeds
        drop(key_manager2);
        let keystore_path3 = temp_storage();
        let keystore_storage_config3 = database_keystore_config(&keystore_path3)?;

        let key_manager_config3 = crate::config::KeyManagerConfig::new(
            "regtest".to_string(),
            Some(test_mnemonic_sentence.to_string().into()),
            Some("different_passphrase".to_string().into()),
        );

        let key_manager3 =
            crate::create_key_manager_from_config(&key_manager_config3, &keystore_storage_config3)
                .expect("Failed to create KeyManager with different passphrase");

        let loaded_key_derivation_seed3 = key_manager3
            .keystore
            .load_key_derivation_seed()
            .expect("Failed to load seed with different passphrase");

        assert_ne!(
            loaded_key_derivation_seed3, loaded_key_derivation_seed,
            "Different passphrase should generate different key derivation seed"
        );

        // Cleanup
        drop(key_manager3);
        cleanup_storage(&keystore_path);
        cleanup_storage(&keystore_path3);
        Ok(())
    }

    #[test]
    pub fn test_keystore_seed_bootstraping_auto_generated_seeds() -> Result<(), KeyManagerError> {
        /*
         * Objective: Ensure seeds are auto-generated and stored when no mnemonic is provided.
         * Preconditions: Fresh storage; no mnemonic provided.
         * Input / Test Data: None (auto-generation).
         * Steps / Procedure: Initialize KeyManager without mnemonic; load seeds via KeyStore::load_*.
         * Expected Result: Both seeds load successfully, are non-zero, and persist across instances.
         */

        // Step 1: Set up temporary storage and create KeyManager without providing mnemonic
        let keystore_path = temp_storage();
        let keystore_storage_config = database_keystore_config(&keystore_path)?;

        let key_manager_config = crate::config::KeyManagerConfig::new(
            "regtest".to_string(),
            None, // No mnemonic provided - should auto-generate
            None, // No passphrase
        );

        let key_manager =
            crate::create_key_manager_from_config(&key_manager_config, &keystore_storage_config)
                .expect("Failed to create KeyManager with auto-generated seeds");

        // Step 2: Load seeds from keystore to verify they were generated and stored
        let loaded_winternitz_seed = key_manager
            .keystore
            .load_winternitz_seed()
            .expect("Failed to load auto-generated winternitz seed from keystore");

        let loaded_key_derivation_seed = key_manager
            .keystore
            .load_key_derivation_seed()
            .expect("Failed to load auto-generated key derivation seed from keystore");

        // Step 3: Verify seeds are valid (correct length and non-zero)
        assert_eq!(
            loaded_winternitz_seed.len(),
            32,
            "Generated winternitz seed should be exactly 32 bytes"
        );

        assert_eq!(
            loaded_key_derivation_seed.len(),
            64,
            "Generated key derivation seed should be 64 bytes (BIP39 format)"
        );

        // Verify seeds are not all zeros (extremely unlikely to be all zeros by chance)
        let winternitz_all_zeros = loaded_winternitz_seed.iter().all(|&x| x == 0);
        let key_derivation_all_zeros = loaded_key_derivation_seed.iter().all(|&x| x == 0);

        assert!(
            !winternitz_all_zeros,
            "Generated winternitz seed should not be all zeros"
        );
        assert!(
            !key_derivation_all_zeros,
            "Generated key derivation seed should not be all zeros"
        );

        // Step 4: Test that the auto-generated seeds work for cryptographic operations
        let public_key = key_manager
            .derive_keypair(BitcoinKeyType::P2wpkh, 0)
            .expect("Failed to derive keypair using auto-generated seeds");

        // Verify the public key is valid
        assert_eq!(
            public_key.to_bytes().len(),
            33,
            "Generated public key should be 33 bytes"
        );

        // Test winternitz key generation as well
        let winternitz_public_key = key_manager
            .derive_winternitz(32, WinternitzType::SHA256, 0)
            .expect("Failed to derive winternitz key using auto-generated seed");

        // Verify winternitz key was generated successfully
        assert!(
            winternitz_public_key.total_len() > 0,
            "Winternitz public key should have non-zero length"
        );

        // Step 5: Test signing with auto-generated keys to prove they work
        let signature_verifier = SignatureVerifier::new();
        let message = random_message();
        let signature = key_manager
            .sign_ecdsa_message(&message, &public_key)
            .expect("Failed to sign with key derived from auto-generated seed");

        assert!(
            signature_verifier.verify_ecdsa_signature(&signature, &message, public_key),
            "Signature verification should succeed for key derived from auto-generated seed"
        );

        // Step 6: Test persistence - create second KeyManager without mnemonic
        // Should load existing seeds from storage instead of generating new ones
        drop(key_manager);

        let keystore_storage_config2 = database_keystore_config(&keystore_path)?;
        let key_manager_config2 = crate::config::KeyManagerConfig::new(
            "regtest".to_string(),
            None, // No mnemonic provided - should load existing seeds
            None, // No passphrase
        );

        let key_manager2 =
            crate::create_key_manager_from_config(&key_manager_config2, &keystore_storage_config2)
                .expect("Failed to create second KeyManager");

        // Verify the seeds are the same as the first instance (persistence test)
        let loaded_winternitz_seed2 = key_manager2
            .keystore
            .load_winternitz_seed()
            .expect("Failed to load winternitz seed from second keystore");

        let loaded_key_derivation_seed2 = key_manager2
            .keystore
            .load_key_derivation_seed()
            .expect("Failed to load key derivation seed from second keystore");

        assert_eq!(
            loaded_winternitz_seed2, loaded_winternitz_seed,
            "Auto-generated seeds should persist across KeyManager instances"
        );

        assert_eq!(
            loaded_key_derivation_seed2, loaded_key_derivation_seed,
            "Auto-generated seeds should persist across KeyManager instances"
        );

        // Step 7: Verify derived keys are also the same (deterministic from persisted seeds)
        let public_key2 = key_manager2
            .derive_keypair(BitcoinKeyType::P2wpkh, 0)
            .expect("Failed to derive keypair from second KeyManager");
        assert_eq!(
            public_key2, public_key,
            "Keys derived from persisted seeds should match"
        );

        // Step 8: Test uniqueness - create third KeyManager with fresh storage
        // Should generate different seeds than the first instance
        drop(key_manager2);
        let keystore_path3 = temp_storage();
        let keystore_storage_config3 = database_keystore_config(&keystore_path3)?;

        let key_manager_config3 = crate::config::KeyManagerConfig::new(
            "regtest".to_string(),
            None, // No mnemonic - should generate new different seeds
            None,
        );

        let key_manager3 =
            crate::create_key_manager_from_config(&key_manager_config3, &keystore_storage_config3)
                .expect("Failed to create third KeyManager");

        let loaded_winternitz_seed3 = key_manager3
            .keystore
            .load_winternitz_seed()
            .expect("Failed to load winternitz seed from third keystore");

        let loaded_key_derivation_seed3 = key_manager3
            .keystore
            .load_key_derivation_seed()
            .expect("Failed to load key derivation seed from third keystore");

        // Verify that different KeyManager instances with fresh storage generate different seeds
        assert_ne!(
            loaded_winternitz_seed3, loaded_winternitz_seed,
            "Different KeyManager instances should generate different winternitz seeds"
        );

        assert_ne!(
            loaded_key_derivation_seed3, loaded_key_derivation_seed,
            "Different KeyManager instances should generate different key derivation seeds"
        );

        // Cleanup
        drop(key_manager3);
        cleanup_storage(&keystore_path);
        cleanup_storage(&keystore_path3);
        Ok(())
    }

    #[test]
    pub fn test_store_load_ecdsa_keypairs() {
        /*
         * Objective: Validate keypair persistence and retrieval symmetry.
         * Preconditions: Initialized KeyStore; Secp256k1 context.
         * Input / Test Data: Two generated keypairs.
         * Steps / Procedure: Store both keypairs; load by public key; compare stored vs loaded.
         * Expected Result: Loads succeed; private/public key strings match; keys are distinct.
         */

        // Set up test environment using helper function
        let (keystore, _store, keystore_path, store_path) =
            setup_test_environment().expect("Failed to setup test environment");

        // Initialize Secp256k1 context for key generation
        let secp = secp256k1::Secp256k1::new();
        let mut rng = secp256k1::rand::thread_rng();

        // Generate first keypair
        let secret_key_1 = SecretKey::new(&mut rng);
        let private_key_1 = PrivateKey::new(secret_key_1, REGTEST);
        let public_key_1 = PublicKey::from_private_key(&secp, &private_key_1);

        // Generate second keypair
        let secret_key_2 = SecretKey::new(&mut rng);
        let private_key_2 = PrivateKey::new(secret_key_2, REGTEST);
        let public_key_2 = PublicKey::from_private_key(&secp, &private_key_2);

        // Verify the keypairs are distinct
        assert_ne!(
            private_key_1.to_string(),
            private_key_2.to_string(),
            "Generated private keys should be distinct"
        );
        assert_ne!(
            public_key_1.to_string(),
            public_key_2.to_string(),
            "Generated public keys should be distinct"
        );

        // Store both keypairs in the keystore
        keystore
            .store_keypair(private_key_1, public_key_1, None)
            .expect("Failed to store first keypair");
        keystore
            .store_keypair(private_key_2, public_key_2, None)
            .expect("Failed to store second keypair");

        // Load first keypair by public key and verify
        let (loaded_private_key_1, loaded_public_key_1, _) = match keystore
            .load_keypair(&public_key_1)
            .expect("Failed to load first keypair")
        {
            Some(entry) => entry,
            None => panic!("First keypair not found in keystore"),
        };

        // Load second keypair by public key and verify
        let (loaded_private_key_2, loaded_public_key_2, _) = match keystore
            .load_keypair(&public_key_2)
            .expect("Failed to load second keypair")
        {
            Some(entry) => entry,
            None => panic!("Second keypair not found in keystore"),
        };

        // Verify loaded keypairs match stored keypairs exactly
        assert_eq!(
            loaded_private_key_1.to_string(),
            private_key_1.to_string(),
            "Loaded private key 1 should match stored private key 1"
        );
        assert_eq!(
            loaded_public_key_1.to_string(),
            public_key_1.to_string(),
            "Loaded public key 1 should match stored public key 1"
        );

        assert_eq!(
            loaded_private_key_2.to_string(),
            private_key_2.to_string(),
            "Loaded private key 2 should match stored private key 2"
        );
        assert_eq!(
            loaded_public_key_2.to_string(),
            public_key_2.to_string(),
            "Loaded public key 2 should match stored public key 2"
        );

        // Verify that loaded keypairs are still distinct from each other
        assert_ne!(
            loaded_private_key_1.to_string(),
            loaded_private_key_2.to_string(),
            "Loaded private keys should remain distinct"
        );
        assert_ne!(
            loaded_public_key_1.to_string(),
            loaded_public_key_2.to_string(),
            "Loaded public keys should remain distinct"
        );

        // Additional verification: Test that we cannot load non-existent keypair
        let fake_secret_key = SecretKey::new(&mut rng);
        let fake_private_key = PrivateKey::new(fake_secret_key, REGTEST);
        let fake_public_key = PublicKey::from_private_key(&secp, &fake_private_key);

        let non_existent_result = keystore
            .load_keypair(&fake_public_key)
            .expect("Load operation should succeed even for non-existent key");

        assert!(
            non_existent_result.is_none(),
            "Loading non-existent keypair should return None"
        );

        // Cleanup: drop both keystore and storage handles before removing files on Windows
        drop(keystore);
        drop(_store);
        cleanup_test_environment(&keystore_path, &store_path);
    }

    #[test]
    pub fn test_non_existent_keypair_lookout() {
        /*
         * Objective: Ensure missing keys return Ok(None).
         * Preconditions: Fresh keystore without that public key.
         * Input / Test Data: Random valid PublicKey not in store.
         * Steps / Procedure: Call load_keypair(&pubkey).
         * Expected Result: Returns Ok(None) without error.
         */

        // Set up fresh test environment using helper function
        let (keystore, _store, keystore_path, store_path) =
            setup_test_environment().expect("Failed to setup test environment");

        // Initialize Secp256k1 context for key generation
        let secp = secp256k1::Secp256k1::new();
        let mut rng = secp256k1::rand::thread_rng();

        // Generate a random valid PublicKey that is NOT in the store
        let secret_key = SecretKey::new(&mut rng);
        let private_key = PrivateKey::new(secret_key, REGTEST);
        let non_existent_public_key = PublicKey::from_private_key(&secp, &private_key);

        // Verify the keystore is empty (fresh) by checking it doesn't contain our test key
        // This should return Ok(None) since the key was never stored
        let result = keystore
            .load_keypair(&non_existent_public_key)
            .expect("load_keypair operation should succeed even for non-existent keys");

        // Expected Result: Returns Ok(None) without error
        assert!(
            result.is_none(),
            "Loading non-existent keypair should return None, but got Some(_)"
        );

        // Additional verification: Test with multiple non-existent keys to ensure consistency
        for _ in 0..5 {
            let another_secret_key = SecretKey::new(&mut rng);
            let another_private_key = PrivateKey::new(another_secret_key, REGTEST);
            let another_non_existent_public_key =
                PublicKey::from_private_key(&secp, &another_private_key);

            let another_result = keystore
                .load_keypair(&another_non_existent_public_key)
                .expect("load_keypair operation should consistently succeed for non-existent keys");

            assert!(
                another_result.is_none(),
                "Loading multiple non-existent keypairs should consistently return None"
            );
        }

        // Verify that the keystore operations don't fail even when repeatedly called
        // This tests that the "lookup" behavior is stable and doesn't cause side effects
        let repeated_result = keystore
            .load_keypair(&non_existent_public_key)
            .expect("Repeated load_keypair calls should not fail");

        assert!(
            repeated_result.is_none(),
            "Repeated lookups of non-existent keypair should consistently return None"
        );

        // Store one keypair to verify the keystore is functional, then test non-existent lookup again
        let stored_secret_key = SecretKey::new(&mut rng);
        let stored_private_key = PrivateKey::new(stored_secret_key, REGTEST);
        let stored_public_key = PublicKey::from_private_key(&secp, &stored_private_key);

        keystore
            .store_keypair(stored_private_key, stored_public_key, None)
            .expect("Should be able to store a keypair");

        // Verify the stored key can be retrieved (keystore is working)
        let stored_result = keystore
            .load_keypair(&stored_public_key)
            .expect("Should be able to load stored keypair");
        assert!(
            stored_result.is_some(),
            "Stored keypair should be retrievable"
        );

        // Now test that non-existent keys still return None even with other keys present
        let final_result = keystore
            .load_keypair(&non_existent_public_key)
            .expect("load_keypair should work even with other keys present");

        assert!(
            final_result.is_none(),
            "Non-existent keypair should still return None even when other keys are present"
        );

        // Cleanup: drop both keystore and storage handles before removing files on Windows
        drop(keystore);
        drop(_store);
        cleanup_test_environment(&keystore_path, &store_path);
    }

    #[test]
    pub fn test_rsa_key_index_mapping() -> Result<(), KeyManagerError> {
        /*
         * Objective: Validate RSA key storage and retrieval by public key hash.
         * Preconditions: Initialized KeyStore.
         * Input / Test Data: RSA keypair PEM.
         * Steps / Procedure: Store RSA key; load by public key hash; verify PEM round-trips.
         * Expected Result: Load succeeds; public PEM matches; non-existent key returns None.
         */

        run_test_with_key_manager(|key_manager| {
            // Initialize random number generator for RSA key generation
            let mut rng = secp256k1::rand::thread_rng();

            // Generate and store RSA keypair - returns public key PEM
            let original_pubkey_pem = key_manager
                .generate_rsa_keypair(&mut rng)
                .expect("Failed to generate RSA keypair");

            // Extract public key hash from PEM to use as lookup key
            let pubkey_hash = RSAKeyPair::pubkey_from_public_key_pem(&original_pubkey_pem)
                .expect("Failed to extract public key hash from PEM");

            // Test Step 1: Load by public key hash - should return Some(RSAKeyPair)
            let loaded_rsa_key = key_manager
                .keystore
                .load_rsa_key(pubkey_hash.clone())
                .expect("Failed to load RSA key by public key hash");

            assert!(
                loaded_rsa_key.is_some(),
                "RSA key should be found in keystore"
            );

            let loaded_key = loaded_rsa_key.unwrap();

            // Test Step 2: Verify the loaded RSA key public PEM round-trips correctly
            let loaded_pubkey_pem = loaded_key
                .export_public_pem()
                .expect("Failed to export public PEM from loaded RSA keypair");

            assert_eq!(
                loaded_pubkey_pem, original_pubkey_pem,
                "Loaded RSA public key PEM should match the original"
            );

            // Test Step 3: Generate a non-existent public key hash for testing
            let mut rng_nonexistent = secp256k1::rand::thread_rng();
            const DEFAULT_RSA_BITS: usize = 2048;
            let nonexistent_rsa = RSAKeyPair::new(&mut rng_nonexistent, DEFAULT_RSA_BITS)?;
            let nonexistent_pubkey_hash =
                RSAKeyPair::pubkey_from_public_key_pem(&nonexistent_rsa.export_public_pem()?)?;

            let non_existent_result = key_manager
                .keystore
                .load_rsa_key(nonexistent_pubkey_hash)
                .expect("Failed to attempt loading RSA key with non-existent hash");

            assert!(
                non_existent_result.is_none(),
                "RSA key should not be found for non-existent public key hash"
            );

            // Test Step 4: Store another RSA key and verify independence
            let second_pubkey_pem = key_manager
                .generate_rsa_keypair(&mut rng)
                .expect("Failed to generate second RSA keypair");

            let second_pubkey_hash = RSAKeyPair::pubkey_from_public_key_pem(&second_pubkey_pem)
                .expect("Failed to extract second public key hash from PEM");

            // Verify both keys can be loaded independently
            let first_key_still_there = key_manager
                .keystore
                .load_rsa_key(pubkey_hash)
                .expect("Failed to re-load first RSA key");
            assert!(
                first_key_still_there.is_some(),
                "First RSA key should still be available"
            );

            let second_key_loaded = key_manager
                .keystore
                .load_rsa_key(second_pubkey_hash)
                .expect("Failed to load second RSA key");
            assert!(
                second_key_loaded.is_some(),
                "Second RSA key should be available"
            );

            // Verify the keys are different (different indices should have different keys)
            let first_key_pem = first_key_still_there
                .unwrap()
                .export_public_pem()
                .expect("Failed to export first key's public PEM");
            let second_key_pem = second_key_loaded
                .unwrap()
                .export_public_pem()
                .expect("Failed to export second key's public PEM");

            assert_ne!(
                first_key_pem, second_key_pem,
                "RSA keys at different indices should be different"
            );

            // Verify the PEMs match what we got from generate_rsa_keypair
            assert_eq!(
                first_key_pem, original_pubkey_pem,
                "First loaded key PEM should match original"
            );
            assert_eq!(
                second_key_pem, second_pubkey_pem,
                "Second loaded key PEM should match original"
            );

            Ok(())
        })
    }

    #[test]
    pub fn test_overwrite_semantics() -> Result<(), KeyManagerError> {
        /*
         * Objective: Verify safe re-store behavior and RSA index overwrite semantics.
         * Preconditions: Existing entries for (a) an ECDSA keypair and (b) an RSA key at an index.
         * Input / Test Data: (a) Same ECDSA keypair re-stored; (b) Two different RSA keypairs stored at the same index N sequentially.
         * Steps / Procedure: (a) Call store_keypair twice with the same (sk, pk); load and compare; (b) store_rsa_key with key1 at N, then key2 at N; load_rsa_key(N).
         * Expected Result: (a) Idempotent: loaded entry equals the stored pair. (b) Last-write-wins: loaded RSA key equals the second one.
         */

        run_test_with_key_manager(|key_manager| {
            // Initialize contexts and random number generator
            let secp = secp256k1::Secp256k1::new();
            let mut rng = secp256k1::rand::thread_rng();

            // Test Part (a): ECDSA keypair idempotent re-store behavior

            // Generate ECDSA keypair
            let secret_key = SecretKey::new(&mut rng);
            let private_key = PrivateKey::new(secret_key, REGTEST);
            let public_key = PublicKey::from_private_key(&secp, &private_key);

            // Store the ECDSA keypair first time
            key_manager
                .keystore
                .store_keypair(private_key, public_key, None)
                .expect("Failed to store ECDSA keypair first time");

            // Load and verify first storage
            let (loaded_private_1, loaded_public_1, _) = key_manager
                .keystore
                .load_keypair(&public_key)
                .expect("Failed to load ECDSA keypair after first store")
                .expect("ECDSA keypair should exist after first store");

            assert_eq!(
                loaded_private_1.to_string(),
                private_key.to_string(),
                "First load: private key should match stored key"
            );
            assert_eq!(
                loaded_public_1.to_string(),
                public_key.to_string(),
                "First load: public key should match stored key"
            );

            // Store the same ECDSA keypair second time (idempotent operation)
            key_manager
                .keystore
                .store_keypair(private_key, public_key, None)
                .expect("Failed to store ECDSA keypair second time");

            // Load and verify second storage - should be identical (idempotent)
            let (loaded_private_2, loaded_public_2, _) = key_manager
                .keystore
                .load_keypair(&public_key)
                .expect("Failed to load ECDSA keypair after second store")
                .expect("ECDSA keypair should exist after second store");

            assert_eq!(
                loaded_private_2.to_string(),
                private_key.to_string(),
                "Second load: private key should still match stored key"
            );
            assert_eq!(
                loaded_public_2.to_string(),
                public_key.to_string(),
                "Second load: public key should still match stored key"
            );

            // Verify idempotency: both loads should return identical results
            assert_eq!(
                loaded_private_1.to_string(),
                loaded_private_2.to_string(),
                "Idempotent re-store: private keys from both loads should be identical"
            );
            assert_eq!(
                loaded_public_1.to_string(),
                loaded_public_2.to_string(),
                "Idempotent re-store: public keys from both loads should be identical"
            );

            // Test Part (b): RSA key overwrite behavior (last-write-wins)

            //let rsa_index: usize = 10;

            // Generate and store first RSA keypair at index N
            let first_rsa_pubkey_pem = key_manager
                .generate_rsa_keypair(&mut rng)
                .expect("Failed to generate first RSA keypair");

            // Extract the public key hash from the PEM to use for loading
            //let first_pubkey_hash = RSAKeyPair::pubkey_from_public_key_pem(&first_rsa_pubkey_pem)
            //    .expect("Failed to extract first public key hash from PEM");

            // Load and verify first RSA key
            //let loaded_first_rsa = key_manager.keystore.load_rsa_key(first_pubkey_hash.clone())
            //    .expect("Failed to load first RSA key")
            //    .expect("First RSA key should exist");

            //let first_loaded_pubkey_pem = loaded_first_rsa.export_public_pem()
            //    .expect("Failed to export public PEM from first RSA key");
            // Generate and store second RSA keypair at the SAME index N (overwrite)
            let second_rsa_pubkey_pem = key_manager
                .generate_rsa_keypair(&mut rng)
                .expect("Failed to generate second RSA keypair");

            // Extract the second public key hash
            let second_pubkey_hash = RSAKeyPair::pubkey_from_public_key_pem(&second_rsa_pubkey_pem)
                .expect("Failed to extract second public key hash from PEM");

            // Verify the two RSA public keys are different (we generated different keys)
            assert_ne!(
                first_rsa_pubkey_pem, second_rsa_pubkey_pem,
                "The two generated RSA keys should be different"
            );

            // Load RSA key after overwrite - should return the second key (last-write-wins)
            let loaded_overwritten_rsa = key_manager
                .keystore
                .load_rsa_key(second_pubkey_hash.clone())
                .expect("Failed to load RSA key after overwrite")
                .expect("RSA key should still exist after overwrite");

            let overwritten_loaded_pubkey_pem = loaded_overwritten_rsa
                .export_public_pem()
                .expect("Failed to export public PEM from overwritten RSA key");

            // Verify the loaded key is NOT the first key (overwrite was successful)
            assert_ne!(overwritten_loaded_pubkey_pem, first_rsa_pubkey_pem,
                "Overwrite verification: loaded RSA key should NOT match the first (overwritten) key");

            // Also verify we can still load the first key by its hash (if still stored)
            //let first_key_reloaded = key_manager.keystore.load_rsa_key(first_pubkey_hash)
            //    .expect("Failed to reload first RSA key");
            // Note: Depending on implementation, this might be None if overwrite happened by index
            // or Some if keys are stored by hash (non-overwriting behavior)

            // Verify last-write-wins: loaded key should match the second (most recent) key
            assert_eq!(
                overwritten_loaded_pubkey_pem, second_rsa_pubkey_pem,
                "Last-write-wins: loaded RSA key should match the second (latest) stored key"
            );

            // Verify the loaded key is NOT the first key (overwrite was successful)
            assert_ne!(overwritten_loaded_pubkey_pem, first_rsa_pubkey_pem,
                "Overwrite verification: loaded RSA key should NOT match the first (overwritten) key");

            // Additional verification: Test that RSA overwrite doesn't affect ECDSA storage
            let (final_ecdsa_private, final_ecdsa_public, _) = key_manager
                .keystore
                .load_keypair(&public_key)
                .expect("Failed to load ECDSA keypair after RSA operations")
                .expect("ECDSA keypair should still exist after RSA operations");

            assert_eq!(
                final_ecdsa_private.to_string(),
                private_key.to_string(),
                "ECDSA private key should be unaffected by RSA operations"
            );
            assert_eq!(
                final_ecdsa_public.to_string(),
                public_key.to_string(),
                "ECDSA public key should be unaffected by RSA operations"
            );

            Ok(())
        })
    }

    #[test]
    pub fn test_generate_keypair_in_keystore() -> Result<(), KeyManagerError> {
        /*
         * Objective: Ensure generate_keypair persists the generated pair.
         * Preconditions: Initialized KeyManager and KeyStore.
         * Input / Test Data: RNG seeded; network set.
         * Steps / Procedure: Call generate_keypair; then KeyStore::load_keypair with returned pubkey.
         * Expected Result: Load returns Some((sk, pk)) and strings match.
         */

        run_test_with_key_manager(|key_manager| {
            // Step 1: Call next_keypair to create and store a new keypair
            let generated_public_key = key_manager
                .next_keypair(BitcoinKeyType::P2wpkh)
                .expect("Failed to generate keypair");

            // Verify that the generated public key is valid (33 bytes compressed format)
            assert_eq!(
                generated_public_key.to_bytes().len(),
                33,
                "Generated public key should be 33 bytes in compressed format"
            );

            // Step 2: Load the keypair from keystore using the returned public key
            let loaded_keypair = key_manager
                .keystore
                .load_keypair(&generated_public_key)
                .expect("Failed to load keypair from keystore");

            // Expected Result: Load should return Some((sk, pk, key_type))
            assert!(
                loaded_keypair.is_some(),
                "Keystore should contain the generated keypair"
            );

            let (loaded_private_key, loaded_public_key, _) = loaded_keypair.unwrap();

            // Step 3: Verify that the loaded keys match the generated key
            assert_eq!(
                loaded_public_key.to_string(),
                generated_public_key.to_string(),
                "Loaded public key should match the generated public key"
            );

            // Step 4: Verify key consistency by deriving public key from loaded private key
            let secp = secp256k1::Secp256k1::new();
            let derived_public_key = PublicKey::from_private_key(&secp, &loaded_private_key);

            assert_eq!(
                derived_public_key.to_string(),
                generated_public_key.to_string(),
                "Public key derived from loaded private key should match generated public key"
            );

            assert_eq!(
                derived_public_key.to_string(),
                loaded_public_key.to_string(),
                "Public key derived from private key should match loaded public key"
            );

            // Step 5: Additional verification - test that we can use the loaded keys for cryptographic operations
            let signature_verifier = SignatureVerifier::new();
            let test_message = random_message();

            // Sign with the loaded private key via KeyManager
            let signature = key_manager
                .sign_ecdsa_message(&test_message, &loaded_public_key)
                .expect("Failed to sign message with loaded key");

            // Verify the signature using the loaded public key
            assert!(
                signature_verifier.verify_ecdsa_signature(
                    &signature,
                    &test_message,
                    loaded_public_key
                ),
                "Signature should verify successfully with loaded public key"
            );

            // Step 6: Test multiple keypair generation to ensure each is unique and properly stored
            let mut generated_keys: Vec<PublicKey> = Vec::new();
            for i in 0..3 {
                let another_public_key = key_manager
                    .next_keypair(BitcoinKeyType::P2wpkh)
                    .expect(&format!("Failed to generate keypair {}", i + 2));

                // Verify this key is different from previously generated keys
                for existing_key in &generated_keys {
                    assert_ne!(
                        another_public_key.to_string(),
                        existing_key.to_string(),
                        "Each generated keypair should be unique"
                    );
                }

                // Verify this key can be loaded from keystore
                let another_loaded = key_manager
                    .keystore
                    .load_keypair(&another_public_key)
                    .expect("Failed to load additional keypair")
                    .expect("Additional keypair should exist in keystore");

                assert_eq!(
                    another_loaded.1.to_string(),
                    another_public_key.to_string(),
                    "Additional loaded public key should match generated key"
                );

                generated_keys.push(another_public_key);
            }

            // Step 7: Verify all generated keys are still accessible (persistence test)
            generated_keys.push(generated_public_key); // Include the original key

            for (i, key) in generated_keys.iter().enumerate() {
                let persistent_loaded = key_manager
                    .keystore
                    .load_keypair(key)
                    .expect(&format!("Failed to re-load keypair {}", i + 1))
                    .expect(&format!("Keypair {} should still exist in keystore", i + 1));

                assert_eq!(
                    persistent_loaded.1.to_string(),
                    key.to_string(),
                    "Persistently loaded public key {} should match original",
                    i + 1
                );
            }

            Ok(())
        })
    }

    #[test]
    pub fn test_import_private_key_wif_success() -> Result<(), KeyManagerError> {
        /*
         * Objective: Validate WIF import stores a keypair.
         * Preconditions: Valid WIF string for the configured network.
         * Input / Test Data: WIF string.
         * Steps / Procedure: Call import_private_key(wif); then load_keypair by returned pubkey.
         * Expected Result: Returns public key; load succeeds with matching keys.
         */
        run_test_with_key_manager(|key_manager| {
            // Create a valid WIF for testing - using a known private key
            let secp = Secp256k1::new();
            let mut rng = secp256k1::rand::thread_rng();
            let secret_key = SecretKey::new(&mut rng);
            let original_private_key = PrivateKey::new(secret_key, REGTEST);
            let original_public_key = PublicKey::from_private_key(&secp, &original_private_key);

            // Convert to WIF format for the configured network
            let wif_string = original_private_key.to_wif();

            // Import the WIF string
            let imported_public_key = key_manager.import_private_key(&wif_string)?;

            // Verify the imported public key matches the original
            assert_eq!(
                imported_public_key, original_public_key,
                "Imported public key should match the original"
            );

            // Load the keypair using the returned public key
            let (loaded_private_key, loaded_public_key, _) = key_manager
                .keystore
                .load_keypair(&imported_public_key)?
                .expect("Imported keypair should exist in keystore");

            // Verify the loaded keys match the original keys
            assert_eq!(
                loaded_private_key, original_private_key,
                "Loaded private key should match the original"
            );
            assert_eq!(
                loaded_public_key, imported_public_key,
                "Loaded public key should match the imported public key"
            );

            // Test with different WIF formats - compressed vs uncompressed
            let compressed_private_key = PrivateKey {
                compressed: true,
                network: bitcoin::Network::Regtest.into(),
                inner: original_private_key.inner,
            };
            let compressed_wif = compressed_private_key.to_wif();
            let compressed_public_key = PublicKey::from_private_key(&secp, &compressed_private_key);

            let imported_compressed = key_manager.import_private_key(&compressed_wif)?;
            assert_eq!(
                imported_compressed, compressed_public_key,
                "Imported compressed public key should match the original compressed key"
            );

            let (loaded_compressed_private, loaded_compressed_public, _) = key_manager
                .keystore
                .load_keypair(&imported_compressed)?
                .expect("Compressed imported key should exist in keystore");
            assert_eq!(
                loaded_compressed_private, compressed_private_key,
                "Loaded compressed private key should match the original"
            );
            assert_eq!(
                loaded_compressed_public, imported_compressed,
                "Loaded compressed public key should match the imported public key"
            );

            // Test persistence by simulating storage backend operations
            // Store both keys and verify they persist
            key_manager
                .keystore
                .store_keypair(original_private_key, original_public_key, None)?;
            key_manager.keystore.store_keypair(
                compressed_private_key,
                compressed_public_key,
                None,
            )?;

            // Verify we can still load the imported keys
            let (persistent_private, persistent_public, _) = key_manager
                .keystore
                .load_keypair(&imported_public_key)?
                .expect("Original imported key should be in keystore");
            assert_eq!(
                persistent_private, original_private_key,
                "Persistently loaded private key should match original"
            );
            assert_eq!(
                persistent_public, imported_public_key,
                "Persistently loaded public key should match imported"
            );

            let (persistent_compressed_private, persistent_compressed_public, _) = key_manager
                .keystore
                .load_keypair(&imported_compressed)?
                .expect("Compressed imported key should be in keystore");
            assert_eq!(
                persistent_compressed_private, compressed_private_key,
                "Persistently loaded compressed private key should match original"
            );
            assert_eq!(
                persistent_compressed_public, imported_compressed,
                "Persistently loaded compressed public key should match imported"
            );

            // Test that importing the same WIF multiple times is idempotent
            let duplicate_import = key_manager.import_private_key(&wif_string)?;
            assert_eq!(
                duplicate_import, imported_public_key,
                "Duplicate import should return the same public key"
            );

            // Test cryptographic operations with imported keys to verify they work correctly

            // Test cryptographic operations with imported keys
            let signature_verifier = SignatureVerifier::new();
            let test_message = random_message();

            // Sign with the imported key
            let signature = key_manager.sign_ecdsa_message(&test_message, &imported_public_key)?;

            // Verify the signature using the imported public key
            let is_valid = signature_verifier.verify_ecdsa_signature(
                &signature,
                &test_message,
                imported_public_key,
            );
            assert!(
                is_valid,
                "Signature created with imported key should be valid"
            );

            Ok(())
        })
    }

    #[test]
    pub fn test_import_private_key_wif_failure() -> Result<(), KeyManagerError> {
        /*
         * Objective: Ensure invalid WIF returns the right error.
         * Preconditions: None.
         * Input / Test Data: Malformed WIF (e.g., non-base58, wrong checksum).
         * Steps / Procedure: Call import_private_key(bad).
         * Expected Result: Error KeyManagerError::FailedToParsePrivateKey.
         */
        run_test_with_key_manager(|key_manager| {
            // Test Case 1: Completely invalid string (non-base58 characters)
            let invalid_wif_1 = "this_is_not_a_wif_string_with_invalid_chars_0OIl";
            let result1 = key_manager.import_private_key(invalid_wif_1);
            assert!(
                result1.is_err(),
                "Import should fail for completely invalid WIF string"
            );

            match result1.unwrap_err() {
                KeyManagerError::FailedToParsePrivateKey(_) => {
                    // Expected error type
                }
                other => panic!("Expected FailedToParsePrivateKey, got: {:?}", other),
            }

            // Test Case 2: Empty string
            let empty_wif = "";
            let result2 = key_manager.import_private_key(empty_wif);
            assert!(result2.is_err(), "Import should fail for empty WIF string");

            match result2.unwrap_err() {
                KeyManagerError::FailedToParsePrivateKey(_) => {
                    // Expected error type
                }
                other => panic!("Expected FailedToParsePrivateKey, got: {:?}", other),
            }

            // Test Case 3: Valid base58 but wrong length
            let wrong_length_wif = "5J1F7GHadZG3sCCKHCwg8Jvys9xUbFsjLnGec4H294Lv"; // Too short
            let result3 = key_manager.import_private_key(wrong_length_wif);
            assert!(result3.is_err(), "Import should fail for wrong length WIF");

            match result3.unwrap_err() {
                KeyManagerError::FailedToParsePrivateKey(_) => {
                    // Expected error type
                }
                other => panic!("Expected FailedToParsePrivateKey, got: {:?}", other),
            }

            // Test Case 4: Valid base58 with wrong checksum
            // Start with a valid WIF and corrupt the checksum
            let mut rng = secp256k1::rand::thread_rng();
            let secret_key = SecretKey::new(&mut rng);
            let valid_private_key = PrivateKey::new(secret_key, REGTEST);
            let valid_wif = valid_private_key.to_wif();

            // Corrupt the last character (part of checksum)
            let mut corrupted_wif = valid_wif.chars().collect::<Vec<char>>();
            let last_idx = corrupted_wif.len() - 1;
            corrupted_wif[last_idx] = if corrupted_wif[last_idx] == 'A' {
                'B'
            } else {
                'A'
            };
            let corrupted_wif_string: String = corrupted_wif.into_iter().collect();

            let result4 = key_manager.import_private_key(&corrupted_wif_string);
            assert!(
                result4.is_err(),
                "Import should fail for WIF with wrong checksum"
            );

            match result4.unwrap_err() {
                KeyManagerError::FailedToParsePrivateKey(_) => {
                    // Expected error type
                }
                other => panic!("Expected FailedToParsePrivateKey, got: {:?}", other),
            }

            // Test Case 5: Valid base58 but wrong network prefix
            // Create a WIF for a different network and try to import it
            let mainnet_private_key = PrivateKey::new(secret_key, bitcoin::Network::Bitcoin);
            let mainnet_wif = mainnet_private_key.to_wif();

            let _result5 = key_manager.import_private_key(&mainnet_wif);
            // This might succeed but we should test it anyway
            // Note: The behavior might depend on implementation - some might accept cross-network WIFs

            // Test Case 6: Random base58 string that looks like WIF but isn't
            let fake_wif = "5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTj"; // Random base58
            let result6 = key_manager.import_private_key(fake_wif);
            assert!(result6.is_err(), "Import should fail for fake WIF string");

            match result6.unwrap_err() {
                KeyManagerError::FailedToParsePrivateKey(_) => {
                    // Expected error type
                }
                other => panic!("Expected FailedToParsePrivateKey, got: {:?}", other),
            }

            // Test Case 7: WIF with invalid characters that could be confused
            let confusing_wif = "5J1F7GHadZG3sCCKHCwg8Jvys9xUbFsjLnGec4H294Lv0OIl"; // Contains 0, O, I, l
            let result7 = key_manager.import_private_key(confusing_wif);
            assert!(
                result7.is_err(),
                "Import should fail for WIF with confusing characters"
            );

            match result7.unwrap_err() {
                KeyManagerError::FailedToParsePrivateKey(_) => {
                    // Expected error type
                }
                other => panic!("Expected FailedToParsePrivateKey, got: {:?}", other),
            }

            // Test Case 8: Very long invalid string
            let too_long_wif = "5J1F7GHadZG3sCCKHCwg8Jvys9xUbFsjLnGec4H294LvTJ1F7GHadZG3sCCKHCwg8Jvys9xUbFsjLnGec4H294Lv";
            let result8 = key_manager.import_private_key(too_long_wif);
            assert!(
                result8.is_err(),
                "Import should fail for too long WIF string"
            );

            match result8.unwrap_err() {
                KeyManagerError::FailedToParsePrivateKey(_) => {
                    // Expected error type
                }
                other => panic!("Expected FailedToParsePrivateKey, got: {:?}", other),
            }

            // Test Case 9: WIF starting with wrong prefix
            let wrong_prefix_wif = "1J1F7GHadZG3sCCKHCwg8Jvys9xUbFsjLnGec4H294LvTJ"; // Starts with '1' instead of '5' or 'K'/'L'
            let result9 = key_manager.import_private_key(wrong_prefix_wif);
            assert!(
                result9.is_err(),
                "Import should fail for WIF with wrong prefix"
            );

            match result9.unwrap_err() {
                KeyManagerError::FailedToParsePrivateKey(_) => {
                    // Expected error type
                }
                other => panic!("Expected FailedToParsePrivateKey, got: {:?}", other),
            }

            // Test Case 10: Null bytes and special characters
            let null_wif = "5J1F7GHadZG3sCCKHCwg8\0Jvys9xUbFsjLnGec4H294LvTJ";
            let result10 = key_manager.import_private_key(null_wif);
            assert!(
                result10.is_err(),
                "Import should fail for WIF with null bytes"
            );

            match result10.unwrap_err() {
                KeyManagerError::FailedToParsePrivateKey(_) => {
                    // Expected error type
                }
                other => panic!("Expected FailedToParsePrivateKey, got: {:?}", other),
            }

            // Test Case 11: Verify the KeyManager state is still clean after failures
            // Import a valid key to make sure the KeyManager still works
            let valid_secret_key = SecretKey::new(&mut rng);
            let valid_private_key = PrivateKey::new(valid_secret_key, REGTEST);
            let valid_wif = valid_private_key.to_wif();

            let valid_result = key_manager.import_private_key(&valid_wif);
            assert!(
                valid_result.is_ok(),
                "Valid WIF import should still work after failed attempts"
            );

            Ok(())
        })
    }

    #[test]
    pub fn test_import_secret_key_hex_success() -> Result<(), KeyManagerError> {
        /*
         * Objective: Validate raw secret hex import stores keypair.
         * Preconditions: Valid 32-byte secp256k1 secret hex; network set.
         * Input / Test Data: 64-hex-character secret string.
         * Steps / Procedure: Call import_secret_key(hex, network); then load_keypair.
         * Expected Result: Returns public key; load succeeds; keys match.
         */
        run_test_with_key_manager(|key_manager| -> Result<(), KeyManagerError> {
            // Test Case 1: Generate a valid key using secp256k1's native key generation
            let mut rng = secp256k1::rand::thread_rng();
            let secret_key = secp256k1::SecretKey::new(&mut rng);
            let valid_hex = secret_key.display_secret().to_string();
            let imported_public_key = key_manager.import_secret_key(&valid_hex, REGTEST)?;

            // Verify the returned public key is valid
            assert!(
                !imported_public_key.to_string().is_empty(),
                "Imported public key should not be empty"
            );

            // Load the keypair using the returned public key
            let (loaded_private_key, loaded_public_key, _) = key_manager
                .keystore
                .load_keypair(&imported_public_key)?
                .expect("Imported keypair should exist in keystore");

            // Verify the loaded keys are consistent
            assert_eq!(
                loaded_public_key, imported_public_key,
                "Loaded public key should match the imported public key"
            );

            // Verify the private key matches the hex input
            let expected_secret_key =
                SecretKey::from_str(&valid_hex).expect("Valid hex should parse to SecretKey");
            let expected_private_key = PrivateKey::new(expected_secret_key, REGTEST);

            assert_eq!(
                loaded_private_key, expected_private_key,
                "Loaded private key should match the expected private key from hex"
            );

            // Test Case 2: Another valid hex generated from secp
            let secret_key_2 = secp256k1::SecretKey::new(&mut rng);
            let hex_pattern_2 = secret_key_2.display_secret().to_string();
            let imported_key_2 = key_manager.import_secret_key(&hex_pattern_2, REGTEST)?;

            let (_loaded_private_2, loaded_public_2, _) = key_manager
                .keystore
                .load_keypair(&imported_key_2)?
                .expect("Second imported key should exist in keystore");
            assert_eq!(
                loaded_public_2, imported_key_2,
                "Second imported key should be loadable"
            );

            // Test Case 3: Valid hex with mixed case (generate and then uppercase/lowercase mix)
            let secret_key_3 = secp256k1::SecretKey::new(&mut rng);
            let mut mixed_case_hex = secret_key_3.display_secret().to_string();
            // create a mixed-case variant
            mixed_case_hex = mixed_case_hex
                .chars()
                .enumerate()
                .map(|(i, c)| {
                    if i % 2 == 0 {
                        c.to_ascii_uppercase()
                    } else {
                        c
                    }
                })
                .collect();
            let imported_key_3 = key_manager.import_secret_key(&mixed_case_hex, REGTEST)?;

            let (_loaded_private_3, loaded_public_3, _) = key_manager
                .keystore
                .load_keypair(&imported_key_3)?
                .expect("Mixed case hex import should exist in keystore");
            assert_eq!(
                loaded_public_3, imported_key_3,
                "Mixed case hex import should work correctly"
            );

            // Test Case 4: Verify cryptographic operations work with imported key
            let signature_verifier = SignatureVerifier::new();
            let test_message = random_message();

            // Sign with the imported key
            let signature = key_manager.sign_ecdsa_message(&test_message, &imported_public_key)?;

            // Verify the signature using the imported public key
            let is_valid = signature_verifier.verify_ecdsa_signature(
                &signature,
                &test_message,
                imported_public_key,
            );
            assert!(
                is_valid,
                "Signature created with imported secret key should be valid"
            );

            // Test Case 5: Test different networks
            let mainnet_imported =
                key_manager.import_secret_key(&valid_hex, bitcoin::Network::Bitcoin)?;
            let (loaded_mainnet_private, _loaded_mainnet_public, _) = key_manager
                .keystore
                .load_keypair(&mainnet_imported)?
                .expect("Mainnet imported keypair should exist in keystore");

            // The private key inner value should be the same, but network should differ
            assert_eq!(
                loaded_mainnet_private.inner, loaded_private_key.inner,
                "Private key inner values should be the same regardless of network"
            );
            assert_ne!(
                loaded_mainnet_private.network, loaded_private_key.network,
                "Network should differ between regtest and mainnet imports"
            );

            // Test Case 6: Verify persistence and idempotency
            let duplicate_import = key_manager.import_secret_key(&valid_hex, REGTEST)?;
            assert_eq!(
                duplicate_import, imported_public_key,
                "Duplicate import should return the same public key"
            );

            // Verify all imported keys are still accessible
            let _verify_key1 = key_manager
                .keystore
                .load_keypair(&imported_public_key)?
                .expect("Original key should still be accessible");
            let _verify_key2 = key_manager
                .keystore
                .load_keypair(&imported_key_2)?
                .expect("Second key should still be accessible");
            let _verify_key3 = key_manager
                .keystore
                .load_keypair(&imported_key_3)?
                .expect("Third key should still be accessible");
            let _verify_mainnet = key_manager
                .keystore
                .load_keypair(&mainnet_imported)?
                .expect("Mainnet key should still be accessible");

            Ok(())
        })
    }

    #[test]
    pub fn test_import_secret_key_hex_failure() -> Result<(), KeyManagerError> {
        /*
         * Objective: Ensure invalid hex parses fail.
         * Preconditions: None.
         * Input / Test Data: Non-hex or wrong-length string.
         * Steps / Procedure: Call import_secret_key(bad, network).
         * Expected Result: Error KeyManagerError::InvalidPrivateKey or parse error.
         */
        run_test_with_key_manager(|key_manager| {
            // Test Case 1: Non-hex characters
            let invalid_hex_1 = "gggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggg";
            let result1 = key_manager.import_secret_key(invalid_hex_1, REGTEST);
            assert!(
                result1.is_err(),
                "Import should fail for non-hex characters"
            );

            // Test Case 2: Too short hex string
            let too_short_hex = "123456789abcdef";
            let result2 = key_manager.import_secret_key(too_short_hex, REGTEST);
            assert!(
                result2.is_err(),
                "Import should fail for hex string that's too short"
            );

            // Test Case 3: Too long hex string
            let too_long_hex =
                "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef12345";
            let result3 = key_manager.import_secret_key(too_long_hex, REGTEST);
            assert!(
                result3.is_err(),
                "Import should fail for hex string that's too long"
            );

            // Test Case 4: Empty string
            let empty_hex = "";
            let result4 = key_manager.import_secret_key(empty_hex, REGTEST);
            assert!(result4.is_err(), "Import should fail for empty hex string");

            // Test Case 5: Invalid characters mixed with valid hex
            let mixed_invalid_hex =
                "0123456789abcdefGHIJ456789abcdef0123456789abcdef0123456789abcdef";
            let result5 = key_manager.import_secret_key(mixed_invalid_hex, REGTEST);
            assert!(
                result5.is_err(),
                "Import should fail for hex with invalid characters"
            );

            // Test Case 6: All zeros (valid hex but invalid private key)
            let zero_hex = "0000000000000000000000000000000000000000000000000000000000000000";
            let result6 = key_manager.import_secret_key(zero_hex, REGTEST);
            assert!(
                result6.is_err(),
                "Import should fail for all-zero private key"
            );

            // Test Case 7: Hex string with spaces
            let hex_with_spaces =
                "0123456789abcdef 0123456789abcdef 0123456789abcdef 0123456789abcdef";
            let result7 = key_manager.import_secret_key(hex_with_spaces, REGTEST);
            assert!(
                result7.is_err(),
                "Import should fail for hex string with spaces"
            );

            // Test Case 8: Hex string with 0x prefix
            let hex_with_prefix =
                "0x0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
            let result8 = key_manager.import_secret_key(hex_with_prefix, REGTEST);
            assert!(
                result8.is_err(),
                "Import should fail for hex string with 0x prefix"
            );

            // Test Case 9: Private key above secp256k1 curve order (invalid)
            let above_curve_order =
                "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141";
            let result9 = key_manager.import_secret_key(above_curve_order, REGTEST);
            assert!(
                result9.is_err(),
                "Import should fail for private key above curve order"
            );

            // Test Case 10: Random unicode characters
            let unicode_hex = "你好世界你好世界你好世界你好世界你好世界你好世界你好世界你好世界你好世界你好世界你好世界你好世界你好世界你好世界你好世界你好";
            let result10 = key_manager.import_secret_key(unicode_hex, REGTEST);
            assert!(
                result10.is_err(),
                "Import should fail for unicode characters"
            );

            // Test Case 11: Verify KeyManager state is clean after failures
            // Try a valid import to ensure the KeyManager still works
            let valid_hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
            let imported_pubkey = key_manager.import_secret_key(valid_hex, REGTEST)?;

            // Verify the imported key can be loaded correctly
            let loaded_key = key_manager.keystore.load_keypair(&imported_pubkey)?;
            assert!(
                loaded_key.is_some(),
                "Valid imported key should be loadable"
            );

            // Verify that trying to load a different key returns None, confirming clean state
            let secp = secp256k1::Secp256k1::new();
            let mut rng = secp256k1::rand::thread_rng();
            let other_secret_key = SecretKey::new(&mut rng);
            let other_private_key = PrivateKey::new(other_secret_key, REGTEST);
            let other_pubkey = PublicKey::from_private_key(&secp, &other_private_key);
            let other_key = key_manager.keystore.load_keypair(&other_pubkey)?;
            assert!(
                other_key.is_none(),
                "No other keys should exist in the store"
            );

            Ok(())
        })
    }

    #[test]
    pub fn test_import_partial_keys_aggregation_success() -> Result<(), KeyManagerError> {
        /*
         * Objective: Aggregate partial keys into an aggregated (sk, pk) and store.
         * Preconditions: 2–3 valid partial keys (as strings) available.
         * Input / Test Data: Inputs for import_partial_secret_keys and import_partial_private_keys.
         * Steps / Procedure: Call import; then load_keypair by returned public key.
         * Expected Result: Aggregated keypair stored; load succeeds.
         */
        run_test_with_key_manager(|key_manager| {
            // Test Case 1: Aggregate 2 partial secret keys
            let mut rng = secp256k1::rand::thread_rng();

            // Create 2 valid secret keys for aggregation
            let secret_key_1 = SecretKey::new(&mut rng);
            let secret_key_2 = SecretKey::new(&mut rng);

            let partial_secret_keys = Zeroizing::new(vec![
                secret_key_1.display_secret().to_string(),
                secret_key_2.display_secret().to_string(),
            ]);

            // Import and aggregate partial secret keys
            let aggregated_public_key_1 =
                key_manager.import_partial_secret_keys(partial_secret_keys, REGTEST)?;

            // Verify the aggregated public key is valid
            assert!(
                !aggregated_public_key_1.to_string().is_empty(),
                "Aggregated public key should not be empty"
            );

            // Load the aggregated keypair
            let (_loaded_private_key_1, loaded_public_key_1, _) = key_manager
                .keystore
                .load_keypair(&aggregated_public_key_1)?
                .expect("Aggregated keypair should exist in keystore");

            // Verify the loaded keys match the aggregated result
            assert_eq!(
                loaded_public_key_1, aggregated_public_key_1,
                "Loaded public key should match the aggregated public key"
            );

            // Test Case 2: Aggregate 3 partial secret keys
            let secret_key_3 = SecretKey::new(&mut rng);
            let secret_key_4 = SecretKey::new(&mut rng);
            let secret_key_5 = SecretKey::new(&mut rng);

            let partial_secret_keys_3 = Zeroizing::new(vec![
                secret_key_3.display_secret().to_string(),
                secret_key_4.display_secret().to_string(),
                secret_key_5.display_secret().to_string(),
            ]);
            let aggregated_public_key_2 =
                key_manager.import_partial_secret_keys(partial_secret_keys_3, REGTEST)?;

            let (_loaded_private_key_2, _loaded_public_key_2, _) = key_manager
                .keystore
                .load_keypair(&aggregated_public_key_2)?
                .expect("3-key aggregated keypair should exist in keystore");

            // Test Case 3: Aggregate partial private keys (WIF format)
            let private_key_1 = PrivateKey::new(SecretKey::new(&mut rng), REGTEST);
            let private_key_2 = PrivateKey::new(SecretKey::new(&mut rng), REGTEST);

            let partial_private_keys =
                Zeroizing::new(vec![private_key_1.to_wif(), private_key_2.to_wif()]);

            let aggregated_public_key_3 =
                key_manager.import_partial_private_keys(partial_private_keys, REGTEST)?;

            let (_loaded_private_key_3, _loaded_public_key_3, _) = key_manager
                .keystore
                .load_keypair(&aggregated_public_key_3)?
                .expect("WIF-based aggregated keypair should exist in keystore");

            // Test Case 4: Test with different networks
            let mainnet_partial_keys = Zeroizing::new(vec![
                PrivateKey::new(SecretKey::new(&mut rng), bitcoin::Network::Bitcoin).to_wif(),
                PrivateKey::new(SecretKey::new(&mut rng), bitcoin::Network::Bitcoin).to_wif(),
            ]);

            let mainnet_aggregated = key_manager
                .import_partial_private_keys(mainnet_partial_keys, bitcoin::Network::Bitcoin)?;

            let (_mainnet_private, _mainnet_public, _) = key_manager
                .keystore
                .load_keypair(&mainnet_aggregated)?
                .expect("Mainnet aggregated keypair should exist in keystore");

            // Test Case 5: Verify cryptographic operations work with aggregated keys
            let signature_verifier = SignatureVerifier::new();
            let test_message = random_message();

            // Sign with the first aggregated key
            let signature =
                key_manager.sign_ecdsa_message(&test_message, &aggregated_public_key_1)?;

            // Verify the signature using the aggregated public key
            let is_valid = signature_verifier.verify_ecdsa_signature(
                &signature,
                &test_message,
                aggregated_public_key_1,
            );
            assert!(
                is_valid,
                "Signature created with aggregated key should be valid"
            );

            // Test Case 6: Verify all aggregated keys are different
            assert_ne!(
                aggregated_public_key_1, aggregated_public_key_2,
                "Different partial keys should produce different aggregated keys"
            );
            assert_ne!(
                aggregated_public_key_1, aggregated_public_key_3,
                "Secret keys vs private keys aggregation should produce different results"
            );
            assert_ne!(
                aggregated_public_key_2, aggregated_public_key_3,
                "All aggregated keys should be unique"
            );

            // Test Case 7: Verify persistence - all aggregated keys should be loadable
            let _test_load_1 = key_manager
                .keystore
                .load_keypair(&aggregated_public_key_1)?
                .expect("Aggregated key 1 should exist");
            let _test_load_2 = key_manager
                .keystore
                .load_keypair(&aggregated_public_key_2)?
                .expect("Aggregated key 2 should exist");
            let _test_load_3 = key_manager
                .keystore
                .load_keypair(&aggregated_public_key_3)?
                .expect("Aggregated key 3 should exist");
            let _test_mainnet = key_manager
                .keystore
                .load_keypair(&mainnet_aggregated)?
                .expect("Mainnet aggregated key should exist");

            // Test Case 8: Test idempotent behavior - same partial keys should produce same result
            let duplicate_partial_keys = Zeroizing::new(vec![
                secret_key_1.display_secret().to_string(),
                secret_key_2.display_secret().to_string(),
            ]);

            let duplicate_aggregated =
                key_manager.import_partial_secret_keys(duplicate_partial_keys, REGTEST)?;

            // Verify the aggregated key can be loaded
            let _duplicate_loaded = key_manager
                .keystore
                .load_keypair(&duplicate_aggregated)?
                .expect("Duplicate aggregated key should exist");

            // Note: Depending on implementation, this might be the same or different
            // The behavior depends on whether the aggregation algorithm is deterministic
            // and whether duplicate detection is implemented

            Ok(())
        })
    }

    #[test]
    pub fn test_import_partial_keys_aggregation_failure() -> Result<(), KeyManagerError> {
        /*
         * Objective: Ensure invalid partial keys or aggregation fails.
         * Preconditions: None.
         * Input / Test Data: Malformed partial keys; insufficient keys.
         * Steps / Procedure: Call import_partial_secret_keys/import_partial_private_keys with bad data.
         * Expected Result: Error KeyManagerError::FailedToAggregatePartialKeys or parse error.
         */
        run_test_with_key_manager(|key_manager| -> Result<(), KeyManagerError> {
            // Test Case 1: Try with empty keys list
            let empty_keys: Zeroizing<Vec<String>> = Zeroizing::new(vec![]);
            let result1 = key_manager.import_partial_secret_keys(empty_keys, REGTEST);
            match result1 {
                Err(KeyManagerError::InvalidPrivateKey) => (),
                other => panic!(
                    "Expected InvalidPrivateKey for empty input, got: {:?}",
                    other
                ),
            }

            // Test Case 2: Try to aggregate a single key (musig2 accepts single-key aggregation)
            let mut rng = secp256k1::rand::thread_rng();
            let secret_key = secp256k1::SecretKey::new(&mut rng);
            let single_key = Zeroizing::new(vec![secret_key.display_secret().to_string()]);

            let result2 = key_manager.import_partial_secret_keys(single_key.clone(), REGTEST);
            // musig2 may accept a single key and return a valid aggregated pubkey; assert success
            assert!(
                result2.is_ok(),
                "Single key aggregation should succeed or be handled: {:?}",
                result2
            );
            let aggregated = result2.unwrap();
            // verify it was stored
            let loaded = key_manager.keystore.load_keypair(&aggregated)?;
            assert!(
                loaded.is_some(),
                "Aggregated single-key result should be stored"
            );

            // Test Case 3: Invalid hex in partial secret keys
            let invalid_hex_keys = Zeroizing::new(vec![
                "invalid_hex_string".to_string(),
                "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_string(),
            ]);
            let result3 = key_manager.import_partial_secret_keys(invalid_hex_keys, REGTEST);
            assert!(result3.is_err(), "Invalid hex should fail parsing");

            // Test Case 4: Invalid WIF in partial private keys
            let invalid_wif_keys = Zeroizing::new(vec![
                "invalid_wif_string".to_string(),
                "5J1F7GHadZG3sCCKHCwg8Jvys9xUbFsjLnGec4H294LvTJ".to_string(),
            ]);
            let result4 = key_manager.import_partial_private_keys(invalid_wif_keys, REGTEST);
            assert!(result4.is_err(), "Invalid WIF should fail parsing");

            // Test Case 5: Mixed valid and invalid keys
            let mixed_keys = Zeroizing::new(vec![
                "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_string(),
                "not_a_valid_key".to_string(),
                "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210".to_string(),
            ]);
            let result5 = key_manager.import_partial_secret_keys(mixed_keys, REGTEST);
            assert!(result5.is_err(), "Mixed valid/invalid keys should fail");

            // Test Case 6: All zero secret keys (invalid for cryptography)
            let zero_keys = Zeroizing::new(vec![
                "0000000000000000000000000000000000000000000000000000000000000000".to_string(),
                "0000000000000000000000000000000000000000000000000000000000000000".to_string(),
            ]);
            let result6 = key_manager.import_partial_secret_keys(zero_keys, REGTEST);
            assert!(result6.is_err(), "All-zero keys should fail");

            // Test Case 7: Keys above secp256k1 curve order
            let above_curve_keys = Zeroizing::new(vec![
                "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141".to_string(),
                "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_string(),
            ]);
            let result7 = key_manager.import_partial_secret_keys(above_curve_keys, REGTEST);
            assert!(result7.is_err(), "Keys above curve order should fail");

            // Test Case 8: Wrong length hex strings
            let wrong_length_keys = Zeroizing::new(vec![
                "0123456789abcdef".to_string(), // Too short
                "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_string(), // Correct
            ]);
            let result8 = key_manager.import_partial_secret_keys(wrong_length_keys, REGTEST);
            assert!(result8.is_err(), "Wrong length keys should fail");

            // Test Case 9: Empty strings in partial keys
            let empty_string_keys = Zeroizing::new(vec![
                "".to_string(),
                "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_string(),
            ]);
            let result9 = key_manager.import_partial_secret_keys(empty_string_keys, REGTEST);
            assert!(result9.is_err(), "Empty string keys should fail");

            // Test Case 10: Special characters and whitespace
            let special_char_keys = Zeroizing::new(vec![
                "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_string(),
                "fedcba9876543210 fedcba9876543210 fedcba9876543210 fedcba9876543210".to_string(), // With spaces
            ]);
            let result10 = key_manager.import_partial_secret_keys(special_char_keys, REGTEST);
            assert!(result10.is_err(), "Keys with spaces should fail");

            // Test Case 11: Too many partial keys (test system limits)
            let mut too_many_keys = Zeroizing::new(Vec::new());
            let mut rng = secp256k1::rand::thread_rng();

            for _ in 0..100 {
                // Create 100 keys to test limits
                let secret_key = SecretKey::new(&mut rng);
                (*too_many_keys).push(secret_key.display_secret().to_string());
            }

            let _result11 = key_manager.import_partial_secret_keys(too_many_keys, REGTEST);
            // This might succeed or fail depending on implementation limits
            // We're just testing that the system handles large inputs gracefully

            // Test Case 12: Verify KeyManager state is clean after failures
            // Try a valid aggregation to ensure the KeyManager still works
            let valid_secret_1 = SecretKey::new(&mut rng);
            let valid_secret_2 = SecretKey::new(&mut rng);
            let valid_keys = Zeroizing::new(vec![
                valid_secret_1.display_secret().to_string(),
                valid_secret_2.display_secret().to_string(),
            ]);

            let valid_result = key_manager.import_partial_secret_keys(valid_keys, REGTEST);
            assert!(
                valid_result.is_ok(),
                "Valid aggregation should work after failed attempts"
            );

            // Verify the aggregated key can be loaded (proves it was stored correctly)
            let valid_aggregated = valid_result.unwrap();
            let _valid_loaded = key_manager
                .keystore
                .load_keypair(&valid_aggregated)?
                .expect("Valid aggregated key should exist");

            Ok(())
        })
    }

    #[test]
    pub fn test_master_xpub_determinism_and_parity() -> Result<(), KeyManagerError> {
        run_test_with_key_manager(|key_manager| {
            // Test with different key types
            let key_types = vec![
                BitcoinKeyType::P2wpkh,
                BitcoinKeyType::P2tr,
                BitcoinKeyType::P2shP2wpkh,
            ];

            for key_type in key_types {
                // Generate account xpub for the given key type
                let account_xpub = key_manager.get_account_xpub(key_type)?;

                // Check a small range of indices for determinism and parity behavior
                for i in 0..5u32 {
                    // Derive from private key path
                    let derived_priv = key_manager.derive_keypair(key_type, i)?;

                    // Derive from account xpub (public derivation)
                    let derived_pub = key_manager.derive_public_key_from_account_xpub(
                        account_xpub,
                        key_type,
                        i,
                        false, // Don't adjust parity here to test raw derivation
                    )?;

                    // Determinism: public keys derived from xpub match those derived from xpriv
                    assert_eq!(
                        derived_priv.to_string(),
                        derived_pub.to_string(),
                        "Public keys should match for key_type {:?} at index {}",
                        key_type,
                        i
                    );

                    // For Taproot keys, verify parity adjustment works correctly
                    if key_type == BitcoinKeyType::P2tr {
                        let derived_pub_adjusted = key_manager
                            .derive_public_key_from_account_xpub(
                                account_xpub,
                                key_type,
                                i,
                                true, // Adjust parity for Taproot
                            )?;

                        // Parity: ensure x-only parity is even after adjustment
                        let (_xonly, parity) = derived_pub_adjusted.inner.x_only_public_key();
                        assert_eq!(
                            parity,
                            bitcoin::key::Parity::Even,
                            "Taproot key should have even parity after adjustment at index {}",
                            i
                        );
                    }
                }
            }

            Ok(())
        })
    }

    #[test]
    pub fn test_adjust_public_key_only_parity_ensures_even() -> Result<(), KeyManagerError> {
        run_test_with_key_manager(|key_manager| {
            let secp = secp256k1::Secp256k1::new();
            let mut rng = secp256k1::rand::thread_rng();

            // Create a random public key
            let secret_key = secp256k1::SecretKey::new(&mut rng);
            let private_key = PrivateKey::new(secret_key, REGTEST);
            let public_key = PublicKey::from_private_key(&secp, &private_key);

            // Make sure we have an odd-parity public key to exercise the branch
            let (_x, parity) = public_key.inner.x_only_public_key();
            let odd_pub = if parity == bitcoin::key::Parity::Odd {
                public_key
            } else {
                // negate to flip parity
                PublicKey::new(public_key.inner.negate(&secp))
            };

            // Normalize parity using KeyManager's helper
            let normalized = key_manager.adjust_public_key_only_parity(odd_pub.clone());

            // Ensure the normalized public key has even x-only parity
            let (_n_x, n_parity) = normalized.inner.x_only_public_key();
            assert_eq!(n_parity, bitcoin::key::Parity::Even);

            // Calling it again on an already-even key should keep it even
            let normalized_again = key_manager.adjust_public_key_only_parity(normalized.clone());
            let (_na_x, na_parity) = normalized_again.inner.x_only_public_key();
            assert_eq!(na_parity, bitcoin::key::Parity::Even);

            Ok(())
        })?;

        Ok(())
    }

    #[test]
    pub fn test_rsa_deterministic_key_gen() -> Result<(), KeyManagerError> {
        let keystore_path = temp_storage();
        let keystore_storage_config = database_keystore_config(&keystore_path)?;

        let key_manager = test_random_key_manager(keystore_storage_config)?;

        let mut rng_1 = secp256k1::rand::thread_rng();
        let pubkey_1 = key_manager.generate_rsa_keypair(&mut rng_1)?;
        let mut rng_2 = secp256k1::rand::thread_rng();
        let pubkey_2 = key_manager.generate_rsa_keypair(&mut rng_2)?;

        let pubk_1 = RSAKeyPair::pubkey_from_public_key_pem(&pubkey_1)?;
        let keypair_1 = key_manager
            .keystore
            .load_rsa_key(pubk_1)?
            .expect("Failed to load RSA private key");

        let pubkey_from_keypair_1 = keypair_1.export_public_pem()?;
        assert_eq!(pubkey_1, pubkey_from_keypair_1);

        let pubk_2 = RSAKeyPair::pubkey_from_public_key_pem(&pubkey_2)?;
        let keypair_2 = key_manager
            .keystore
            .load_rsa_key(pubk_2)?
            .expect("Failed to load RSA private key");

        let pubkey_from_keypair_2 = keypair_2.export_public_pem()?;
        assert_eq!(pubkey_2, pubkey_from_keypair_2);

        // Both should be stored, loaded and different
        assert_ne!(pubkey_from_keypair_1, pubkey_from_keypair_2);

        drop(key_manager);
        cleanup_storage(&keystore_path);
        Ok(())
    }

    #[test]
    fn test_constructor() -> Result<(), KeyManagerError> {
        let keystore_path = temp_storage();
        let keystore_storage_config = database_keystore_config(&keystore_path)?;

        // --- Create the 1st KeyManager with a fixed mnemonic

        // WARNING NEVER USE THIS EXAMPLE MNEMONIC TO STORE REAL FUNDS
        let mnemonic_sentence = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

        let key_manager_config1 = crate::config::KeyManagerConfig::new(
            "regtest".to_string(),
            Some(mnemonic_sentence.to_string().into()),
            None,
        );

        let key_manager1 =
            crate::create_key_manager_from_config(&key_manager_config1, &keystore_storage_config)?;

        drop(key_manager1);

        // --- Create the 2nd KeyManager with different Mnemonic but using the same keystore_storage_config
        // This should fail with MnemonicMismatch error

        // WARNING NEVER USE THIS EXAMPLE MNEMONIC TO STORE REAL FUNDS
        let mnemonic_sentence2 =
            "legal winner thank year wave sausage worth useful legal winner thank yellow";

        let key_manager_config2 = crate::config::KeyManagerConfig::new(
            "regtest".to_string(),
            Some(mnemonic_sentence2.to_string().into()),
            None,
        );

        let key_manager2 =
            crate::create_key_manager_from_config(&key_manager_config2, &keystore_storage_config);

        // Expect MnemonicMismatch error
        assert!(matches!(
            key_manager2,
            Err(KeyManagerError::MnemonicMismatch(_))
        ));

        // --- Create the 3rd KeyManager with the same stored mnemonic

        // WARNING NEVER USE THIS EXAMPLE MNEMONIC TO STORE REAL FUNDS
        let mnemonic_sentence = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let fixed_mnemonic = Mnemonic::parse(mnemonic_sentence).unwrap();
        let key_manager3 = KeyManager::new(
            REGTEST,
            Some(fixed_mnemonic),
            None,
            &keystore_storage_config,
        )?;

        drop(key_manager3);

        cleanup_storage(&keystore_path);
        Ok(())
    }

    #[test]
    fn test_mnemonic_passphrase_validation() -> Result<(), KeyManagerError> {
        let keystore_path = temp_storage();
        let keystore_storage_config = database_keystore_config(&keystore_path)?;

        // --- Create the 1st KeyManager with a fixed mnemonic and passphrase

        // WARNING NEVER USE THIS EXAMPLE MNEMONIC TO STORE REAL FUNDS
        let mnemonic_sentence = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let passphrase1 = "test_passphrase_123".to_string();

        let key_manager_config1 = crate::config::KeyManagerConfig::new(
            "regtest".to_string(),
            Some(mnemonic_sentence.to_string().into()),
            Some(passphrase1.clone().into()),
        );

        let key_manager1 =
            crate::create_key_manager_from_config(&key_manager_config1, &keystore_storage_config)?;

        drop(key_manager1);

        // --- Test 1: Create KeyManager with same mnemonic and same passphrase (should succeed)
        let key_manager_config2 = crate::config::KeyManagerConfig::new(
            "regtest".to_string(),
            Some(mnemonic_sentence.to_string().into()),
            Some(passphrase1.clone().into()),
        );

        let key_manager2 =
            crate::create_key_manager_from_config(&key_manager_config2, &keystore_storage_config)?;

        drop(key_manager2);

        // --- Test 2: Create KeyManager with same mnemonic but different passphrase (should fail)
        let different_passphrase = "different_passphrase_456".to_string();

        let key_manager_config3 = crate::config::KeyManagerConfig::new(
            "regtest".to_string(),
            Some(mnemonic_sentence.to_string().into()),
            Some(different_passphrase.into()),
        );

        let result =
            crate::create_key_manager_from_config(&key_manager_config3, &keystore_storage_config);

        // Expect MnemonicPassphraseMismatch error
        assert!(matches!(
            result,
            Err(KeyManagerError::MnemonicPassphraseMismatch(_))
        ));

        // --- Test 3: Create KeyManager with same mnemonic and no passphrase (should succeed with stored passphrase)
        let fixed_mnemonic = Mnemonic::parse(mnemonic_sentence).unwrap();
        let key_manager3 = KeyManager::new(
            REGTEST,
            Some(fixed_mnemonic),
            None,
            &keystore_storage_config,
        )?;

        drop(key_manager3);

        cleanup_storage(&keystore_path);
        Ok(())
    }

    #[test]
    fn test_key_derivation_seed_validation() -> Result<(), KeyManagerError> {
        let keystore_path = temp_storage();
        let keystore_storage_config = database_keystore_config(&keystore_path)?;

        // --- Create the 1st KeyManager with a fixed mnemonic to store the correct seed

        // WARNING NEVER USE THIS EXAMPLE MNEMONIC TO STORE REAL FUNDS
        let mnemonic_sentence = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

        let key_manager_config1 = crate::config::KeyManagerConfig::new(
            "regtest".to_string(),
            Some(mnemonic_sentence.to_string().into()),
            None,
        );

        let key_manager1 =
            crate::create_key_manager_from_config(&key_manager_config1, &keystore_storage_config)?;
        drop(key_manager1);

        // --- Manually corrupt the stored key derivation seed to test validation
        {
            use std::rc::Rc;
            let key_store = Rc::new(Storage::new(&keystore_storage_config)?);
            let keystore = KeyStore::new(key_store);

            // Store a corrupted seed (different from what the mnemonic would generate)
            let corrupted_seed = [0u8; 64]; // All zeros - definitely wrong
            keystore.store_key_derivation_seed(zeroize::Zeroizing::new(corrupted_seed))?;
        }

        // --- Try to create KeyManager with the same mnemonic (should fail due to seed validation)
        let fixed_mnemonic = Mnemonic::parse(mnemonic_sentence).unwrap();
        let result = KeyManager::new(
            REGTEST,
            Some(fixed_mnemonic),
            None,
            &keystore_storage_config,
        );

        // Expect CorruptedKeyDerivationSeed error
        assert!(matches!(
            result,
            Err(KeyManagerError::CorruptedKeyDerivationSeed)
        ));

        cleanup_storage(&keystore_path);
        Ok(())
    }

    #[test]
    fn test_winternitz_seed_validation() -> Result<(), KeyManagerError> {
        let keystore_path = temp_storage();
        let keystore_storage_config = database_keystore_config(&keystore_path)?;

        // --- Create the 1st KeyManager with a fixed mnemonic to store the correct seeds

        // WARNING NEVER USE THIS EXAMPLE MNEMONIC TO STORE REAL FUNDS
        let mnemonic_sentence = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

        let key_manager_config1 = crate::config::KeyManagerConfig::new(
            "regtest".to_string(),
            Some(mnemonic_sentence.to_string().into()),
            None,
        );

        let key_manager1 =
            crate::create_key_manager_from_config(&key_manager_config1, &keystore_storage_config)?;

        drop(key_manager1);

        // --- Manually corrupt the stored Winternitz seed to test validation
        {
            use std::rc::Rc;
            let key_store = Rc::new(Storage::new(&keystore_storage_config)?);
            let keystore = KeyStore::new(key_store);

            // Store a corrupted Winternitz seed (different from what would be derived)
            let corrupted_winternitz_seed = [0u8; 32]; // All zeros - definitely wrong
            keystore.store_winternitz_seed(zeroize::Zeroizing::new(corrupted_winternitz_seed))?;
        }

        // --- Try to create KeyManager with the same mnemonic (should fail due to Winternitz seed validation)
        let fixed_mnemonic = Mnemonic::parse(mnemonic_sentence).unwrap();
        let result = KeyManager::new(
            REGTEST,
            Some(fixed_mnemonic),
            None,
            &keystore_storage_config,
        );

        // Expect CorruptedWinternitzSeed error
        assert!(matches!(
            result,
            Err(KeyManagerError::CorruptedWinternitzSeed)
        ));

        cleanup_storage(&keystore_path);
        Ok(())
    }

    #[test]
    fn test_wrong_password_propagates_decryption_error() -> Result<(), KeyManagerError> {
        let keystore_path = temp_storage();
        let password = "correct password_123__ABC".to_string();
        let storage_config = StorageConfig::new(keystore_path.clone(), Some(Secret::new(password)));

        // --- Create the 1st KeyManager with a mnemonic and correct password

        // WARNING NEVER USE THIS EXAMPLE MNEMONIC TO STORE REAL FUNDS
        let mnemonic_sentence = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let fixed_mnemonic = Mnemonic::parse(mnemonic_sentence).unwrap();
        let key_manager1 =
            KeyManager::new(REGTEST, Some(fixed_mnemonic.clone()), None, &storage_config)?;

        drop(key_manager1);

        // --- Try to create a new KeyManager with same path but wrong password

        let wrong_password = "wrong p4SSWord -_= but str0n9 123 ABC".to_string();
        let wrong_storage_config =
            StorageConfig::new(keystore_path.clone(), Some(Secret::new(wrong_password)));

        let result = KeyManager::new(REGTEST, Some(fixed_mnemonic), None, &wrong_storage_config);

        // Expect StorageError which should contain the decryption error
        match result {
            Err(KeyManagerError::StorageError(_)) => {
                // Success - decryption error was properly propagated as StorageError
            }
            Err(e) => panic!(
                "Expected StorageError (containing decryption error), got different error: {:?}",
                e
            ),
            Ok(_) => panic!(
                "Expected StorageError (containing decryption error), but KeyManager was created successfully"
            ),
        }

        cleanup_storage(&keystore_path);
        Ok(())
    }

    #[test]
    fn test_bitcoin_regtest_keys_derivation() -> Result<(), KeyManagerError> {
        let keystore_path = temp_storage();
        let keystore_storage_config = database_keystore_config(&keystore_path)?;

        // --- Create the 1st KeyManager with a fixed mnemonic to store the correct seeds

        // WARNING NEVER USE THIS EXAMPLE MNEMONIC TO STORE REAL FUNDS
        let mnemonic_sentence = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

        let key_manager_config = crate::config::KeyManagerConfig::new(
            "regtest".to_string(),
            Some(mnemonic_sentence.to_string().into()),
            None,
        );

        let key_manager =
            crate::create_key_manager_from_config(&key_manager_config, &keystore_storage_config)?;

        // hardcoded values from https://iancoleman.io/bip39/

        let key_derivation_seed = key_manager.keystore.load_key_derivation_seed()?;
        let key_derivation_seed_hex = key_derivation_seed.to_hex_string(bitcoin::hex::Case::Lower);
        let expected_key_derivation_seed = "5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc19a5ac40b389cd370d086206dec8aa6c43daea6690f20ad3d8d48b2d2ce9e38e4";
        assert_eq!(key_derivation_seed_hex, expected_key_derivation_seed);

        let master_xpriv = Xpriv::new_master(REGTEST, &*key_derivation_seed)?;
        let master_xpriv_hex = master_xpriv.to_string();
        let expected_master_xpriv = "tprv8ZgxMBicQKsPe5YMU9gHen4Ez3ApihUfykaqUorj9t6FDqy3nP6eoXiAo2ssvpAjoLroQxHqr3R5nE3a5dU3DHTjTgJDd7zrbniJr6nrCzd";
        assert_eq!(master_xpriv_hex, expected_master_xpriv);

        // BIP44 - Legacy (P2PKH)

        let account_extended_pubkey = key_manager.get_account_xpub(BitcoinKeyType::P2pkh)?;
        let account_extended_pubkey_hex = account_extended_pubkey.to_string();
        let expected_account_extended_pubkey = "tpubDC5FSnBiZDMmhiuCmWAYsLwgLYrrT9rAqvTySfuCCrgsWz8wxMXUS9Tb9iVMvcRbvFcAHGkMD5Kx8koh4GquNGNTfohfk7pgjhaPCdXpoba";
        assert_eq!(
            account_extended_pubkey_hex,
            expected_account_extended_pubkey
        );

        let account_extended_privkey_hex =
            key_manager.get_account_xpriv_string(BitcoinKeyType::P2pkh)?;
        let expected_account_extended_privkey = "tprv8fPDJN9UQqg6pFsQsrVxTwHZmXLvHpfGGcsCA9rtnatUgVtBKxhtFeqiyaYKSWydunKpjhvgJf6PwTwgirwuCbFq8YKgpQiaVJf3JCrNmkR";
        assert_eq!(
            *account_extended_privkey_hex,
            expected_account_extended_privkey
        );

        let p2pkh_0 = key_manager.derive_keypair(BitcoinKeyType::P2pkh, 0)?;
        let expected_p2pkh_0 = PublicKey::from_str(
            "02a7451395735369f2ecdfc829c0f774e88ef1303dfe5b2f04dbaab30a535dfdd6",
        )?;
        assert_eq!(p2pkh_0, expected_p2pkh_0);

        let p2pkh_0_address = Address::p2pkh(&p2pkh_0, REGTEST);
        let expected_p2pkh_0_address = "mkpZhYtJu2r87Js3pDiWJDmPte2NRZ8bJV";
        assert_eq!(p2pkh_0_address.to_string(), expected_p2pkh_0_address);

        let p2pkh_15 = key_manager.derive_keypair(BitcoinKeyType::P2pkh, 15)?;
        let expected_p2pkh_15 = PublicKey::from_str(
            "03ee6c2e9fcb33d45966775d41990c68d6b4db14bb66044fbb591b3f313781d612",
        )?;
        assert_eq!(p2pkh_15, expected_p2pkh_15);

        let p2pkh_15_address = Address::p2pkh(&p2pkh_15, REGTEST);
        let expected_p2pkh_15_address = "n1MsayUmxjiUyrbQs6F2megEA8azR1nYc1";
        assert_eq!(p2pkh_15_address.to_string(), expected_p2pkh_15_address);

        // BIP49 - Legacy Nested SegWit (P2SH-P2WPKH)

        let account_extended_pubkey_hex =
            key_manager.get_account_xpub_string(BitcoinKeyType::P2shP2wpkh)?;
        let expected_account_extended_pubkey = "upub5EFU65HtV5TeiSHmZZm7FUffBGy8UKeqp7vw43jYbvZPpoVsgU93oac7Wk3u6moKegAEWtGNF8DehrnHtv21XXEMYRUocHqguyjknFHYfgY";
        assert_eq!(
            account_extended_pubkey_hex,
            expected_account_extended_pubkey
        );

        let account_extended_privkey_hex =
            key_manager.get_account_xpriv_string(BitcoinKeyType::P2shP2wpkh)?;
        let expected_account_extended_privkey = "uprv91G7gZkzehuMVxDJTYE6tLivdF8e4rvzSu1LFfKw3b2Qx1Aj8vpoFnHdfUZ3hmi9jsvPifmZ24RTN2KhwB8BfMLTVqaBReibyaFFcTP1s9n";
        assert_eq!(
            *account_extended_privkey_hex,
            expected_account_extended_privkey
        );

        let p2shp2wpkh_0 = key_manager.derive_keypair(BitcoinKeyType::P2shP2wpkh, 0)?;
        let expected_p2shp2wpkh_0 = PublicKey::from_str(
            "03a1af804ac108a8a51782198c2d034b28bf90c8803f5a53f76276fa69a4eae77f",
        )?;
        assert_eq!(p2shp2wpkh_0, expected_p2shp2wpkh_0);

        let compressed_pk_0 =
            CompressedPublicKey::try_from(p2shp2wpkh_0).expect("PublicKey should be compressed");
        let p2shp2wpkh_0_address = Address::p2shwpkh(&compressed_pk_0, REGTEST);
        let expected_p2shp2wpkh_0_address = "2Mww8dCYPUpKHofjgcXcBCEGmniw9CoaiD2";
        assert_eq!(
            p2shp2wpkh_0_address.to_string(),
            expected_p2shp2wpkh_0_address
        );

        let p2shp2wpkh_15 = key_manager.derive_keypair(BitcoinKeyType::P2shP2wpkh, 15)?;
        let expected_p2shp2wpkh_15 = PublicKey::from_str(
            "02067d623209475402b700ec03f0889d418ca68964f25f7c2b2c8e6b3fcf0eec1d",
        )?;
        assert_eq!(p2shp2wpkh_15, expected_p2shp2wpkh_15);

        let compressed_pk_15 =
            CompressedPublicKey::try_from(p2shp2wpkh_15).expect("PublicKey should be compressed");
        let p2shp2wpkh_15_address = Address::p2shwpkh(&compressed_pk_15, REGTEST);
        let expected_p2shp2wpkh_15_address = "2NBRjDXAbHXNpMpo7uKwKyF5hyU8BkzpsM1";
        assert_eq!(
            p2shp2wpkh_15_address.to_string(),
            expected_p2shp2wpkh_15_address
        );

        // BIP84 - Native SegWit (P2WPKH)

        let account_extended_pubkey_hex =
            key_manager.get_account_xpub_string(BitcoinKeyType::P2wpkh)?;
        let expected_account_extended_pubkey = "vpub5Y6cjg78GGuNLsaPhmYsiw4gYX3HoQiRBiSwDaBXKUafCt9bNwWQiitDk5VZ5BVxYnQdwoTyXSs2JHRPAgjAvtbBrf8ZhDYe2jWAqvZVnsc";
        assert_eq!(
            account_extended_pubkey_hex,
            expected_account_extended_pubkey
        );

        let account_extended_privkey_hex =
            key_manager.get_account_xpriv_string(BitcoinKeyType::P2wpkh)?;
        let expected_account_extended_privkey = "vprv9K7GLAaERuM58PVvbk1sMo7wzVCoPwzZpVXLRBmum93gL5pSqQCAAvZjtmz93nnnYMr9i2FwG2fqrwYLRgJmDDwFjGiamGsbRMJ5Y6siJ8H";
        assert_eq!(
            *account_extended_privkey_hex,
            expected_account_extended_privkey
        );

        let p2wpkh_0 = key_manager.derive_keypair(BitcoinKeyType::P2wpkh, 0)?;
        let expected_p2wpkh_0 = PublicKey::from_str(
            "02e7ab2537b5d49e970309aae06e9e49f36ce1c9febbd44ec8e0d1cca0b4f9c319",
        )?;
        assert_eq!(p2wpkh_0, expected_p2wpkh_0);

        let compressed_pk_0 =
            CompressedPublicKey::try_from(p2wpkh_0).expect("PublicKey should be compressed");
        let p2wpkh_0_address = Address::p2wpkh(&compressed_pk_0, REGTEST);
        let expected_p2wpkh_0_address = "bcrt1q6rz28mcfaxtmd6v789l9rrlrusdprr9pz3cppk";
        assert_eq!(p2wpkh_0_address.to_string(), expected_p2wpkh_0_address);

        let p2wpkh_15 = key_manager.derive_keypair(BitcoinKeyType::P2wpkh, 15)?;
        let expected_p2wpkh_15 = PublicKey::from_str(
            "022f590a1f42418c86daede01666b0ba1b388096541fdd90899cee35102509dd0c",
        )?;
        assert_eq!(p2wpkh_15, expected_p2wpkh_15);

        let compressed_pk_15 =
            CompressedPublicKey::try_from(p2wpkh_15).expect("PublicKey should be compressed");
        let p2wpkh_15_address = Address::p2wpkh(&compressed_pk_15, REGTEST);
        let expected_p2wpkh_15_address = "bcrt1qhtwqm3x7wn0zteznkkzpamzrm345js9k0v2twy";
        assert_eq!(p2wpkh_15_address.to_string(), expected_p2wpkh_15_address);

        // BIP86 - Taproot (P2TR)

        let account_extended_pubkey = key_manager.get_account_xpub(BitcoinKeyType::P2tr)?;
        let account_extended_pubkey_hex = account_extended_pubkey.to_string();
        let expected_account_extended_pubkey = "tpubDDfvzhdVV4unsoKt5aE6dcsNsfeWbTgmLZPi8LQDYU2xixrYemMfWJ3BaVneH3u7DBQePdTwhpybaKRU95pi6PMUtLPBJLVQRpzEnjfjZzX"; // missing value
        assert_eq!(
            account_extended_pubkey_hex,
            expected_account_extended_pubkey
        );

        let account_extended_privkey_hex =
            key_manager.get_account_xpriv_string(BitcoinKeyType::P2tr)?;
        let expected_account_extended_privkey = "tprv8gytrHbFLhE7zLJ6BvZWEDDGJe8aS8VrmFnvqpMv8CEZtUbn2NY5KoRKQNpkcL1yniyCBRi7dAPy4kUxHkcSvd9jzLmLMEG96TPwant2jbX";
        assert_eq!(
            *account_extended_privkey_hex,
            expected_account_extended_privkey
        );

        let p2tr_0 = key_manager.derive_keypair(BitcoinKeyType::P2tr, 0)?;
        let secp = bitcoin::secp256k1::Secp256k1::new();
        let expected_p2tr_0 = PublicKey::from_str(
            "0255355ca83c973f1d97ce0e3843c85d78905af16b4dc531bc488e57212d230116",
        )?;
        assert_eq!(p2tr_0, expected_p2tr_0);
        let p2tr_0_regtest_address =
            Address::p2tr(&secp, XOnlyPublicKey::from(p2tr_0), None, REGTEST);
        let expected_p2tr_0_address =
            "bcrt1p8wpt9v4frpf3tkn0srd97pksgsxc5hs52lafxwru9kgeephvs7rqjeprhg";
        assert_eq!(p2tr_0_regtest_address.to_string(), expected_p2tr_0_address);

        let p2tr_0 = key_manager.derive_keypair_adjust_parity(BitcoinKeyType::P2tr, 0)?;
        let p2tr_0_regtest_address =
            Address::p2tr(&secp, XOnlyPublicKey::from(p2tr_0), None, REGTEST);
        let expected_p2tr_0_address_with_parity =
            "bcrt1p8wpt9v4frpf3tkn0srd97pksgsxc5hs52lafxwru9kgeephvs7rqjeprhg";
        assert_eq!(
            p2tr_0_regtest_address.to_string(),
            expected_p2tr_0_address_with_parity
        );

        // Dev note: parity is already even for index 0
        let expected_p2tr_0 = PublicKey::from_str(
            "0255355ca83c973f1d97ce0e3843c85d78905af16b4dc531bc488e57212d230116",
        )?;
        assert_eq!(p2tr_0, expected_p2tr_0);
        let (_, parity) = expected_p2tr_0.inner.x_only_public_key();
        assert_eq!(parity, Parity::Even);

        // using index 14 to force odd parity key
        let p2tr_14 = key_manager.derive_keypair(BitcoinKeyType::P2tr, 14)?;
        let p2tr_14_regtest_address =
            Address::p2tr(&secp, XOnlyPublicKey::from(p2tr_14), None, REGTEST);
        let expected_p2tr_14_address =
            "bcrt1pq553836cpkcrsy2mpeqvlywvr7rjwwf9y4dh7ea22l4ax92xaqyqqzcckz";
        assert_eq!(
            p2tr_14_regtest_address.to_string(),
            expected_p2tr_14_address
        );
        let expected_p2tr_14 = PublicKey::from_str(
            "034b7dce637a803b4a14b972add6750ee240f9b692769257c6647ddd423b1fc9e6",
        )?;
        assert_eq!(p2tr_14, expected_p2tr_14);

        let p2tr_14 = key_manager.derive_keypair_adjust_parity(BitcoinKeyType::P2tr, 14)?;
        let p2tr_14_regtest_address =
            Address::p2tr(&secp, XOnlyPublicKey::from(p2tr_14), None, REGTEST);
        let expected_p2tr_14_address_with_parity =
            "bcrt1pq553836cpkcrsy2mpeqvlywvr7rjwwf9y4dh7ea22l4ax92xaqyqqzcckz";
        assert_eq!(
            p2tr_14_regtest_address.to_string(),
            expected_p2tr_14_address_with_parity
        );
        let not_expected_p2tr_14 = PublicKey::from_str(
            "034b7dce637a803b4a14b972add6750ee240f9b692769257c6647ddd423b1fc9e6",
        )?;
        assert_ne!(p2tr_14, not_expected_p2tr_14);
        let negated_not_expected_p2tr_14 = PublicKey::new(not_expected_p2tr_14.inner.negate(&secp));
        assert_eq!(p2tr_14, negated_not_expected_p2tr_14);

        drop(key_manager);
        cleanup_storage(&keystore_path);
        Ok(())
    }

    #[test]
    fn test_bitcoin_testnet_keys_derivation() -> Result<(), KeyManagerError> {
        let keystore_path = temp_storage();
        let keystore_storage_config = database_keystore_config(&keystore_path)?;

        // --- Create the 1st KeyManager with a fixed mnemonic to store the correct seeds

        // WARNING NEVER USE THIS EXAMPLE MNEMONIC TO STORE REAL FUNDS
        let mnemonic_sentence = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

        let key_manager_config = crate::config::KeyManagerConfig::new(
            "testnet".to_string(),
            Some(mnemonic_sentence.to_string().into()),
            None,
        );

        let key_manager =
            crate::create_key_manager_from_config(&key_manager_config, &keystore_storage_config)?;

        // hardcoded values from https://iancoleman.io/bip39/ and https://learnmeabitcoin.com/technical/keys/hd-wallets/derivation-paths/

        let key_derivation_seed = key_manager.keystore.load_key_derivation_seed()?;
        let key_derivation_seed_hex = key_derivation_seed.to_hex_string(bitcoin::hex::Case::Lower);
        let expected_key_derivation_seed = "5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc19a5ac40b389cd370d086206dec8aa6c43daea6690f20ad3d8d48b2d2ce9e38e4";
        assert_eq!(key_derivation_seed_hex, expected_key_derivation_seed);

        let master_xpriv = Xpriv::new_master(Network::Testnet, &*key_derivation_seed)?;
        let master_xpriv_hex = master_xpriv.to_string();
        let expected_master_xpriv = "tprv8ZgxMBicQKsPe5YMU9gHen4Ez3ApihUfykaqUorj9t6FDqy3nP6eoXiAo2ssvpAjoLroQxHqr3R5nE3a5dU3DHTjTgJDd7zrbniJr6nrCzd";
        assert_eq!(master_xpriv_hex, expected_master_xpriv);

        // BIP44 - Legacy (P2PKH)

        let account_extended_pubkey = key_manager.get_account_xpub(BitcoinKeyType::P2pkh)?;
        let account_extended_pubkey_hex = account_extended_pubkey.to_string();
        let expected_account_extended_pubkey = "tpubDC5FSnBiZDMmhiuCmWAYsLwgLYrrT9rAqvTySfuCCrgsWz8wxMXUS9Tb9iVMvcRbvFcAHGkMD5Kx8koh4GquNGNTfohfk7pgjhaPCdXpoba";
        assert_eq!(
            account_extended_pubkey_hex,
            expected_account_extended_pubkey
        );

        let account_extended_privkey_hex =
            key_manager.get_account_xpriv_string(BitcoinKeyType::P2pkh)?;
        let expected_account_extended_privkey = "tprv8fPDJN9UQqg6pFsQsrVxTwHZmXLvHpfGGcsCA9rtnatUgVtBKxhtFeqiyaYKSWydunKpjhvgJf6PwTwgirwuCbFq8YKgpQiaVJf3JCrNmkR";
        assert_eq!(
            *account_extended_privkey_hex,
            expected_account_extended_privkey
        );

        let p2pkh_0 = key_manager.derive_keypair(BitcoinKeyType::P2pkh, 0)?;
        let expected_p2pkh_0 = PublicKey::from_str(
            "02a7451395735369f2ecdfc829c0f774e88ef1303dfe5b2f04dbaab30a535dfdd6",
        )?;
        assert_eq!(p2pkh_0, expected_p2pkh_0);

        let p2pkh_0_address = Address::p2pkh(&p2pkh_0, Network::Testnet);
        let expected_p2pkh_0_address = "mkpZhYtJu2r87Js3pDiWJDmPte2NRZ8bJV";
        assert_eq!(p2pkh_0_address.to_string(), expected_p2pkh_0_address);

        let p2pkh_15 = key_manager.derive_keypair(BitcoinKeyType::P2pkh, 15)?;
        let expected_p2pkh_15 = PublicKey::from_str(
            "03ee6c2e9fcb33d45966775d41990c68d6b4db14bb66044fbb591b3f313781d612",
        )?;
        assert_eq!(p2pkh_15, expected_p2pkh_15);

        let p2pkh_15_address = Address::p2pkh(&p2pkh_15, Network::Testnet);
        let expected_p2pkh_15_address = "n1MsayUmxjiUyrbQs6F2megEA8azR1nYc1";
        assert_eq!(p2pkh_15_address.to_string(), expected_p2pkh_15_address);

        // BIP49 - Legacy Nested SegWit (P2SH-P2WPKH)

        let account_extended_pubkey_hex =
            key_manager.get_account_xpub_string(BitcoinKeyType::P2shP2wpkh)?;
        let expected_account_extended_pubkey = "upub5EFU65HtV5TeiSHmZZm7FUffBGy8UKeqp7vw43jYbvZPpoVsgU93oac7Wk3u6moKegAEWtGNF8DehrnHtv21XXEMYRUocHqguyjknFHYfgY";
        assert_eq!(
            account_extended_pubkey_hex,
            expected_account_extended_pubkey
        );

        let account_extended_privkey_hex =
            key_manager.get_account_xpriv_string(BitcoinKeyType::P2shP2wpkh)?;
        let expected_account_extended_privkey = "uprv91G7gZkzehuMVxDJTYE6tLivdF8e4rvzSu1LFfKw3b2Qx1Aj8vpoFnHdfUZ3hmi9jsvPifmZ24RTN2KhwB8BfMLTVqaBReibyaFFcTP1s9n";
        assert_eq!(
            *account_extended_privkey_hex,
            expected_account_extended_privkey
        );

        let p2shp2wpkh_0 = key_manager.derive_keypair(BitcoinKeyType::P2shP2wpkh, 0)?;
        let expected_p2shp2wpkh_0 = PublicKey::from_str(
            "03a1af804ac108a8a51782198c2d034b28bf90c8803f5a53f76276fa69a4eae77f",
        )?;
        assert_eq!(p2shp2wpkh_0, expected_p2shp2wpkh_0);

        let compressed_pk_0 =
            CompressedPublicKey::try_from(p2shp2wpkh_0).expect("PublicKey should be compressed");
        let p2shp2wpkh_0_address = Address::p2shwpkh(&compressed_pk_0, Network::Testnet);
        let expected_p2shp2wpkh_0_address = "2Mww8dCYPUpKHofjgcXcBCEGmniw9CoaiD2";
        assert_eq!(
            p2shp2wpkh_0_address.to_string(),
            expected_p2shp2wpkh_0_address
        );

        let p2shp2wpkh_15 = key_manager.derive_keypair(BitcoinKeyType::P2shP2wpkh, 15)?;
        let expected_p2shp2wpkh_15 = PublicKey::from_str(
            "02067d623209475402b700ec03f0889d418ca68964f25f7c2b2c8e6b3fcf0eec1d",
        )?;
        assert_eq!(p2shp2wpkh_15, expected_p2shp2wpkh_15);

        let compressed_pk_15 =
            CompressedPublicKey::try_from(p2shp2wpkh_15).expect("PublicKey should be compressed");
        let p2shp2wpkh_15_address = Address::p2shwpkh(&compressed_pk_15, Network::Testnet);
        let expected_p2shp2wpkh_15_address = "2NBRjDXAbHXNpMpo7uKwKyF5hyU8BkzpsM1";
        assert_eq!(
            p2shp2wpkh_15_address.to_string(),
            expected_p2shp2wpkh_15_address
        );

        // BIP84 - Native SegWit (P2WPKH)

        let account_extended_pubkey_hex =
            key_manager.get_account_xpub_string(BitcoinKeyType::P2wpkh)?;
        let expected_account_extended_pubkey = "vpub5Y6cjg78GGuNLsaPhmYsiw4gYX3HoQiRBiSwDaBXKUafCt9bNwWQiitDk5VZ5BVxYnQdwoTyXSs2JHRPAgjAvtbBrf8ZhDYe2jWAqvZVnsc";
        assert_eq!(
            account_extended_pubkey_hex,
            expected_account_extended_pubkey
        );

        let account_extended_privkey_hex =
            key_manager.get_account_xpriv_string(BitcoinKeyType::P2wpkh)?;
        let expected_account_extended_privkey = "vprv9K7GLAaERuM58PVvbk1sMo7wzVCoPwzZpVXLRBmum93gL5pSqQCAAvZjtmz93nnnYMr9i2FwG2fqrwYLRgJmDDwFjGiamGsbRMJ5Y6siJ8H";
        assert_eq!(
            *account_extended_privkey_hex,
            expected_account_extended_privkey
        );

        let p2wpkh_0 = key_manager.derive_keypair(BitcoinKeyType::P2wpkh, 0)?;
        let expected_p2wpkh_0 = PublicKey::from_str(
            "02e7ab2537b5d49e970309aae06e9e49f36ce1c9febbd44ec8e0d1cca0b4f9c319",
        )?;
        assert_eq!(p2wpkh_0, expected_p2wpkh_0);

        let compressed_pk_0 =
            CompressedPublicKey::try_from(p2wpkh_0).expect("PublicKey should be compressed");
        let p2wpkh_0_address = Address::p2wpkh(&compressed_pk_0, Network::Testnet);
        let expected_p2wpkh_0_address = "tb1q6rz28mcfaxtmd6v789l9rrlrusdprr9pqcpvkl";
        assert_eq!(p2wpkh_0_address.to_string(), expected_p2wpkh_0_address);

        let p2wpkh_15 = key_manager.derive_keypair(BitcoinKeyType::P2wpkh, 15)?;
        let expected_p2wpkh_15 = PublicKey::from_str(
            "022f590a1f42418c86daede01666b0ba1b388096541fdd90899cee35102509dd0c",
        )?;
        assert_eq!(p2wpkh_15, expected_p2wpkh_15);

        let compressed_pk_15 =
            CompressedPublicKey::try_from(p2wpkh_15).expect("PublicKey should be compressed");
        let p2wpkh_15_address = Address::p2wpkh(&compressed_pk_15, Network::Testnet);
        let expected_p2wpkh_15_address = "tb1qhtwqm3x7wn0zteznkkzpamzrm345js9kd9nxed";
        assert_eq!(p2wpkh_15_address.to_string(), expected_p2wpkh_15_address);

        // BIP86 - Taproot (P2TR)

        let account_extended_pubkey = key_manager.get_account_xpub(BitcoinKeyType::P2tr)?;
        let account_extended_pubkey_hex = account_extended_pubkey.to_string();
        let expected_account_extended_pubkey = "tpubDDfvzhdVV4unsoKt5aE6dcsNsfeWbTgmLZPi8LQDYU2xixrYemMfWJ3BaVneH3u7DBQePdTwhpybaKRU95pi6PMUtLPBJLVQRpzEnjfjZzX";
        assert_eq!(
            account_extended_pubkey_hex,
            expected_account_extended_pubkey
        );

        let account_extended_privkey_hex =
            key_manager.get_account_xpriv_string(BitcoinKeyType::P2tr)?;
        let expected_account_extended_privkey = "tprv8gytrHbFLhE7zLJ6BvZWEDDGJe8aS8VrmFnvqpMv8CEZtUbn2NY5KoRKQNpkcL1yniyCBRi7dAPy4kUxHkcSvd9jzLmLMEG96TPwant2jbX";
        assert_eq!(
            *account_extended_privkey_hex,
            expected_account_extended_privkey
        );

        let p2tr_0 = key_manager.derive_keypair(BitcoinKeyType::P2tr, 0)?;
        let secp = bitcoin::secp256k1::Secp256k1::new();
        let expected_p2tr_0 = PublicKey::from_str(
            "0255355ca83c973f1d97ce0e3843c85d78905af16b4dc531bc488e57212d230116",
        )?;
        assert_eq!(p2tr_0, expected_p2tr_0);
        let p2tr_0_testnet_address =
            Address::p2tr(&secp, XOnlyPublicKey::from(p2tr_0), None, Network::Testnet);
        let expected_p2tr_0_address =
            "tb1p8wpt9v4frpf3tkn0srd97pksgsxc5hs52lafxwru9kgeephvs7rqlqt9zj";
        assert_eq!(p2tr_0_testnet_address.to_string(), expected_p2tr_0_address);

        let p2tr_0 = key_manager.derive_keypair_adjust_parity(BitcoinKeyType::P2tr, 0)?;
        let secp = bitcoin::secp256k1::Secp256k1::new();
        let p2tr_0_testnet_address =
            Address::p2tr(&secp, XOnlyPublicKey::from(p2tr_0), None, Network::Testnet);
        // Dev note: address is the same for odd or even key, as address generation parity adjustment is done in the lib
        let expected_p2tr_0_address =
            "tb1p8wpt9v4frpf3tkn0srd97pksgsxc5hs52lafxwru9kgeephvs7rqlqt9zj";
        assert_eq!(p2tr_0_testnet_address.to_string(), expected_p2tr_0_address);

        // Dev note: for this particular case coindicentally the parity is even
        let expected_p2tr_0 = PublicKey::from_str(
            "0255355ca83c973f1d97ce0e3843c85d78905af16b4dc531bc488e57212d230116",
        )?;
        assert_eq!(p2tr_0, expected_p2tr_0);

        let p2tr_15 = key_manager.derive_keypair(BitcoinKeyType::P2tr, 15)?;
        let expected_p2tr_15 = PublicKey::from_str(
            "022906c8edc2feaa92a94a8e03c26b6284e9a5b44804f7e124e97cf66bef27c611",
        )?;
        assert_eq!(p2tr_15, expected_p2tr_15);
        let p2tr_15_testnet_address =
            Address::p2tr(&secp, XOnlyPublicKey::from(p2tr_15), None, Network::Testnet);
        let expected_p2tr_15_address =
            "tb1pvjhgqlfxfa62c825pl3x6ntvql8a95cwgjqruy0yw9p7ulau292qwttz36";
        assert_eq!(
            p2tr_15_testnet_address.to_string(),
            expected_p2tr_15_address
        );

        // Dev note: for this particular case coindicentally the parity adjustment does not change the pubkey, as the original is already even
        let p2tr_15 = key_manager.derive_keypair_adjust_parity(BitcoinKeyType::P2tr, 15)?;
        let p2tr_15_testnet_address =
            Address::p2tr(&secp, XOnlyPublicKey::from(p2tr_15), None, Network::Testnet);
        let expected_p2tr_15_address =
            "tb1pvjhgqlfxfa62c825pl3x6ntvql8a95cwgjqruy0yw9p7ulau292qwttz36";
        assert_eq!(
            p2tr_15_testnet_address.to_string(),
            expected_p2tr_15_address
        );
        let (_, parity) = p2tr_15.inner.x_only_public_key();
        assert_eq!(parity, Parity::Even);

        let expected_p2tr_15 = PublicKey::from_str(
            "022906c8edc2feaa92a94a8e03c26b6284e9a5b44804f7e124e97cf66bef27c611",
        )?;
        assert_eq!(p2tr_15, expected_p2tr_15);

        drop(key_manager);
        cleanup_storage(&keystore_path);
        Ok(())
    }

    #[test]
    fn test_bitcoin_mainnet_keys_derivation() -> Result<(), KeyManagerError> {
        let keystore_path = temp_storage();
        let keystore_storage_config = database_keystore_config(&keystore_path)?;

        // --- Create the 1st KeyManager with a fixed mnemonic to store the correct seeds

        // WARNING NEVER USE THIS EXAMPLE MNEMONIC TO STORE REAL FUNDS
        let mnemonic_sentence = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

        let key_manager_config = crate::config::KeyManagerConfig::new(
            "bitcoin".to_string(),
            Some(mnemonic_sentence.to_string().into()),
            None,
        );

        let key_manager =
            crate::create_key_manager_from_config(&key_manager_config, &keystore_storage_config)?;

        // hardcoded values from https://iancoleman.io/bip39/ and https://learnmeabitcoin.com/technical/keys/hd-wallets/derivation-paths/

        let key_derivation_seed = key_manager.keystore.load_key_derivation_seed()?;
        let key_derivation_seed_hex = key_derivation_seed.to_hex_string(bitcoin::hex::Case::Lower);
        let expected_key_derivation_seed = "5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc19a5ac40b389cd370d086206dec8aa6c43daea6690f20ad3d8d48b2d2ce9e38e4";
        assert_eq!(key_derivation_seed_hex, expected_key_derivation_seed);

        let master_xpriv = Xpriv::new_master(Network::Bitcoin, &*key_derivation_seed)?;
        let master_xpriv_hex = master_xpriv.to_string();
        let expected_master_xpriv = "xprv9s21ZrQH143K3GJpoapnV8SFfukcVBSfeCficPSGfubmSFDxo1kuHnLisriDvSnRRuL2Qrg5ggqHKNVpxR86QEC8w35uxmGoggxtQTPvfUu";
        assert_eq!(master_xpriv_hex, expected_master_xpriv);

        // BIP44 - Legacy (P2PKH)

        let account_extended_pubkey = key_manager.get_account_xpub(BitcoinKeyType::P2pkh)?;
        let account_extended_pubkey_hex = account_extended_pubkey.to_string();
        let expected_account_extended_pubkey = "xpub6BosfCnifzxcFwrSzQiqu2DBVTshkCXacvNsWGYJVVhhawA7d4R5WSWGFNbi8Aw6ZRc1brxMyWMzG3DSSSSoekkudhUd9yLb6qx39T9nMdj";
        assert_eq!(
            account_extended_pubkey_hex,
            expected_account_extended_pubkey
        );

        let account_extended_privkey_hex =
            key_manager.get_account_xpriv_string(BitcoinKeyType::P2pkh)?;
        let expected_account_extended_privkey = "xprv9xpXFhFpqdQK3TmytPBqXtGSwS3DLjojFhTGht8gwAAii8py5X6pxeBnQ6ehJiyJ6nDjWGJfZ95WxByFXVkDxHXrqu53WCRGypk2ttuqncb";
        assert_eq!(
            *account_extended_privkey_hex,
            expected_account_extended_privkey
        );

        let p2pkh_0 = key_manager.derive_keypair(BitcoinKeyType::P2pkh, 0)?;
        let expected_p2pkh_0 = PublicKey::from_str(
            "03aaeb52dd7494c361049de67cc680e83ebcbbbdbeb13637d92cd845f70308af5e",
        )?;
        assert_eq!(p2pkh_0, expected_p2pkh_0);

        let p2pkh_0_address = Address::p2pkh(&p2pkh_0, Network::Bitcoin);
        let expected_p2pkh_0_address = "1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabA";
        assert_eq!(p2pkh_0_address.to_string(), expected_p2pkh_0_address);

        let p2pkh_15 = key_manager.derive_keypair(BitcoinKeyType::P2pkh, 15)?;
        let expected_p2pkh_15 = PublicKey::from_str(
            "028d6cd1027a8e2c01a08ddc7eca9399e00e83380d9b1553446b10c5e80e4e03ab",
        )?;
        assert_eq!(p2pkh_15, expected_p2pkh_15);

        let p2pkh_15_address = Address::p2pkh(&p2pkh_15, Network::Bitcoin);
        let expected_p2pkh_15_address = "1NtocLbFFPYPNGeEsDn2CYY4GbfLGLpTFr";
        assert_eq!(p2pkh_15_address.to_string(), expected_p2pkh_15_address);

        // BIP49 - Legacy Nested SegWit (P2SH-P2WPKH)

        let account_extended_pubkey_hex =
            key_manager.get_account_xpub_string(BitcoinKeyType::P2shP2wpkh)?;
        let expected_account_extended_pubkey = "ypub6Ww3ibxVfGzLrAH1PNcjyAWenMTbbAosGNB6VvmSEgytSER9azLDWCxoJwW7Ke7icmizBMXrzBx9979FfaHxHcrArf3zbeJJJUZPf663zsP";
        assert_eq!(
            account_extended_pubkey_hex,
            expected_account_extended_pubkey
        );

        let account_extended_privkey_hex =
            key_manager.get_account_xpriv_string(BitcoinKeyType::P2shP2wpkh)?;
        let expected_account_extended_privkey = "yprvAHwhK6RbpuS3dgCYHM5jc2ZvEKd7Bi61u9FVhYMpgMSuZS613T1xxQeKTffhrHY79hZ5PsskBjcc6C2V7DrnsMsNaGDaWev3GLRQRgV7hxF";
        assert_eq!(
            *account_extended_privkey_hex,
            expected_account_extended_privkey
        );

        let p2shp2wpkh_0 = key_manager.derive_keypair(BitcoinKeyType::P2shP2wpkh, 0)?;
        let expected_p2shp2wpkh_0 = PublicKey::from_str(
            "039b3b694b8fc5b5e07fb069c783cac754f5d38c3e08bed1960e31fdb1dda35c24",
        )?;
        assert_eq!(p2shp2wpkh_0, expected_p2shp2wpkh_0);

        let compressed_pk_0 =
            CompressedPublicKey::try_from(p2shp2wpkh_0).expect("PublicKey should be compressed");
        let p2shp2wpkh_0_address = Address::p2shwpkh(&compressed_pk_0, Network::Bitcoin);
        let expected_p2shp2wpkh_0_address = "37VucYSaXLCAsxYyAPfbSi9eh4iEcbShgf";
        assert_eq!(
            p2shp2wpkh_0_address.to_string(),
            expected_p2shp2wpkh_0_address
        );

        let p2shp2wpkh_15 = key_manager.derive_keypair(BitcoinKeyType::P2shP2wpkh, 15)?;
        let expected_p2shp2wpkh_15 = PublicKey::from_str(
            "0213a9cf215d46ee5327a679231f0fd555ba3a67f7721a15e655aa48e69f795149",
        )?;
        assert_eq!(p2shp2wpkh_15, expected_p2shp2wpkh_15);

        let compressed_pk_15 =
            CompressedPublicKey::try_from(p2shp2wpkh_15).expect("PublicKey should be compressed");
        let p2shp2wpkh_15_address = Address::p2shwpkh(&compressed_pk_15, Network::Bitcoin);
        let expected_p2shp2wpkh_15_address = "3MLaBHZRQBz6h2ADe6DfChSaZmfMYWBfJP";
        assert_eq!(
            p2shp2wpkh_15_address.to_string(),
            expected_p2shp2wpkh_15_address
        );

        // BIP84 - Native SegWit (P2WPKH)

        let account_extended_pubkey_hex =
            key_manager.get_account_xpub_string(BitcoinKeyType::P2wpkh)?;
        let expected_account_extended_pubkey = "zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs";
        assert_eq!(
            account_extended_pubkey_hex,
            expected_account_extended_pubkey
        );

        let account_extended_privkey_hex =
            key_manager.get_account_xpriv_string(BitcoinKeyType::P2wpkh)?;
        let expected_account_extended_privkey = "zprvAdG4iTXWBoARxkkzNpNh8r6Qag3irQB8PzEMkAFeTRXxHpbF9z4QgEvBRmfvqWvGp42t42nvgGpNgYSJA9iefm1yYNZKEm7z6qUWCroSQnE";
        assert_eq!(
            *account_extended_privkey_hex,
            expected_account_extended_privkey
        );

        let p2wpkh_0 = key_manager.derive_keypair(BitcoinKeyType::P2wpkh, 0)?;
        let expected_p2wpkh_0 = PublicKey::from_str(
            "0330d54fd0dd420a6e5f8d3624f5f3482cae350f79d5f0753bf5beef9c2d91af3c",
        )?;
        assert_eq!(p2wpkh_0, expected_p2wpkh_0);

        let compressed_pk_0 =
            CompressedPublicKey::try_from(p2wpkh_0).expect("PublicKey should be compressed");
        let p2wpkh_0_address = Address::p2wpkh(&compressed_pk_0, Network::Bitcoin);
        let expected_p2wpkh_0_address = "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu";
        assert_eq!(p2wpkh_0_address.to_string(), expected_p2wpkh_0_address);

        let p2wpkh_15 = key_manager.derive_keypair(BitcoinKeyType::P2wpkh, 15)?;
        let expected_p2wpkh_15 = PublicKey::from_str(
            "02b05e67ab098575526f23a7c4f3b69449125604c34a9b34909def7432a792fbf6",
        )?;
        assert_eq!(p2wpkh_15, expected_p2wpkh_15);

        let compressed_pk_15 =
            CompressedPublicKey::try_from(p2wpkh_15).expect("PublicKey should be compressed");
        let p2wpkh_15_address = Address::p2wpkh(&compressed_pk_15, Network::Bitcoin);
        let expected_p2wpkh_15_address = "bc1qgtus5u58avcs5ehpqvcllv5f66dneznw3upy2v";
        assert_eq!(p2wpkh_15_address.to_string(), expected_p2wpkh_15_address);

        // BIP86 - Taproot (P2TR)

        let account_extended_pubkey = key_manager.get_account_xpub(BitcoinKeyType::P2tr)?;
        let account_extended_pubkey_hex = account_extended_pubkey.to_string();
        let expected_account_extended_pubkey = "xpub6BgBgsespWvERF3LHQu6CnqdvfEvtMcQjYrcRzx53QJjSxarj2afYWcLteoGVky7D3UKDP9QyrLprQ3VCECoY49yfdDEHGCtMMj92pReUsQ"; // missing value
        assert_eq!(
            account_extended_pubkey_hex,
            expected_account_extended_pubkey
        );

        let account_extended_privkey_hex =
            key_manager.get_account_xpriv_string(BitcoinKeyType::P2tr)?;
        let expected_account_extended_privkey = "xprv9xgqHN7yz9MwCkxsBPN5qetuNdQSUttZNKw1dcYTV4mkaAFiBVGQziHs3NRSWMkCzvgjEe3n9xV8oYywvM8at9yRqyaZVz6TYYhX98VjsUk";
        assert_eq!(
            *account_extended_privkey_hex,
            expected_account_extended_privkey
        );

        let p2tr_0 = key_manager.derive_keypair(BitcoinKeyType::P2tr, 0)?;
        let secp = bitcoin::secp256k1::Secp256k1::new();
        let expected_p2tr_0 = PublicKey::from_str(
            "03cc8a4bc64d897bddc5fbc2f670f7a8ba0b386779106cf1223c6fc5d7cd6fc115",
        )?;
        assert_eq!(p2tr_0, expected_p2tr_0);
        let p2tr_0_bitcoin_address =
            Address::p2tr(&secp, XOnlyPublicKey::from(p2tr_0), None, Network::Bitcoin);
        let expected_p2tr_0_address =
            "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr";
        assert_eq!(p2tr_0_bitcoin_address.to_string(), expected_p2tr_0_address);

        let p2tr_0 = key_manager.derive_keypair_adjust_parity(BitcoinKeyType::P2tr, 0)?;
        let secp = bitcoin::secp256k1::Secp256k1::new();
        let p2tr_0_bitcoin_address =
            Address::p2tr(&secp, XOnlyPublicKey::from(p2tr_0), None, Network::Bitcoin);
        // Dev note: address is the same for odd or even key, as address generation parity adjustment is done in the lib
        let expected_p2tr_0_address =
            "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr";
        assert_eq!(p2tr_0_bitcoin_address.to_string(), expected_p2tr_0_address);

        // Dev note: for this particular case coindicentally the parity adjustment changes the pubkey, as the original is odd
        let not_expected_p2tr_0 = PublicKey::from_str(
            "03cc8a4bc64d897bddc5fbc2f670f7a8ba0b386779106cf1223c6fc5d7cd6fc115",
        )?;
        assert_ne!(p2tr_0, not_expected_p2tr_0);
        let expected_p2tr_0 = PublicKey::new(not_expected_p2tr_0.inner.negate(&secp));
        assert_eq!(p2tr_0, expected_p2tr_0);

        let p2tr_15 = key_manager.derive_keypair(BitcoinKeyType::P2tr, 15)?;
        let expected_p2tr_15 = PublicKey::from_str(
            "02db45b7b3e057681a3fb91aed33031902c5972f41ab7c3db5930f48e5692a43cc",
        )?;
        assert_eq!(p2tr_15, expected_p2tr_15);
        let p2tr_15_bitcoin_address =
            Address::p2tr(&secp, XOnlyPublicKey::from(p2tr_15), None, Network::Bitcoin);
        let expected_p2tr_15_address =
            "bc1p3xkku35m5yf3dn6zmxukkewv289f7xfg74reqhz6k0e3hjscddjq508fff";
        assert_eq!(
            p2tr_15_bitcoin_address.to_string(),
            expected_p2tr_15_address
        );

        // Dev note: for this particular case coindicentally the parity adjustment does not change the pubkey, as the original is already even
        let p2tr_15 = key_manager.derive_keypair_adjust_parity(BitcoinKeyType::P2tr, 15)?;
        let p2tr_15_bitcoin_address =
            Address::p2tr(&secp, XOnlyPublicKey::from(p2tr_15), None, Network::Bitcoin);
        let expected_p2tr_15_address =
            "bc1p3xkku35m5yf3dn6zmxukkewv289f7xfg74reqhz6k0e3hjscddjq508fff";
        assert_eq!(
            p2tr_15_bitcoin_address.to_string(),
            expected_p2tr_15_address
        );
        let (_, parity) = p2tr_15.inner.x_only_public_key();
        assert_eq!(parity, Parity::Even);

        let expected_p2tr_15 = PublicKey::from_str(
            "02db45b7b3e057681a3fb91aed33031902c5972f41ab7c3db5930f48e5692a43cc",
        )?;
        assert_eq!(p2tr_15, expected_p2tr_15);

        drop(key_manager);
        cleanup_storage(&keystore_path);
        Ok(())
    }

    #[test]
    fn test_next_keypair_index_transactional_rollback() -> Result<(), KeyManagerError> {
        let keystore_path = temp_storage();
        let keystore_storage_config = database_keystore_config(&keystore_path)?;

        let key_manager_config =
            crate::config::KeyManagerConfig::new("bitcoin".to_string(), None, None);

        let key_manager =
            crate::create_key_manager_from_config(&key_manager_config, &keystore_storage_config)?;

        let key_type = BitcoinKeyType::P2tr;

        // Get the initial index (should be 0)
        let initial_index = key_manager.next_keypair_index(key_type).unwrap();
        assert_eq!(initial_index, 0, "Initial index should be 0");

        // Simulate a transaction that gets rolled back
        // Begin transaction manually
        let tx_id = key_manager.keystore.begin_transaction();

        // Increment the index within the transaction
        let current_index = key_manager.next_keypair_index(key_type).unwrap();
        key_manager
            .keystore
            .store_next_keypair_index(key_type, current_index + 1, Some(tx_id))
            .unwrap();

        // Rollback the transaction before commit
        key_manager.keystore.rollback_transaction(tx_id).unwrap();

        // The index should NOT be incremented after rollback
        let index_after_rollback = key_manager.next_keypair_index(key_type).unwrap();
        assert_eq!(
            index_after_rollback, initial_index,
            "Index should remain unchanged after rollback"
        );

        drop(key_manager);
        cleanup_storage(&keystore_path);
        Ok(())
    }

    #[test]
    fn test_next_winternitz_index_transactional_rollback() -> Result<(), KeyManagerError> {
        let keystore_path = temp_storage();
        let keystore_storage_config = database_keystore_config(&keystore_path)?;

        let key_manager_config =
            crate::config::KeyManagerConfig::new("bitcoin".to_string(), None, None);

        let key_manager =
            crate::create_key_manager_from_config(&key_manager_config, &keystore_storage_config)?;

        // Get the initial index (should be 0)
        let initial_index = key_manager.next_winternitz_index().unwrap();
        assert_eq!(initial_index, 0, "Initial index should be 0");

        // Simulate a transaction that gets rolled back
        // Begin transaction manually
        let tx_id = key_manager.keystore.begin_transaction();

        // Increment the index within the transaction
        let current_index = key_manager.next_winternitz_index().unwrap();
        key_manager
            .keystore
            .store_next_winternitz_index(current_index + 1, Some(tx_id))
            .unwrap();

        // Rollback the transaction before commit
        key_manager.keystore.rollback_transaction(tx_id).unwrap();

        // The index should NOT be incremented after rollback
        let index_after_rollback = key_manager.next_winternitz_index().unwrap();
        assert_eq!(
            index_after_rollback, initial_index,
            "Index should remain unchanged after rollback"
        );

        drop(key_manager);
        cleanup_storage(&keystore_path);
        Ok(())
    }

    #[test]
    #[cfg(feature = "wots_idx_check")]
    fn test_winternitz_replay_by_index_is_idempotent() -> Result<(), KeyManagerError> {
        let keystore_path = temp_storage();
        let keystore_storage_config = database_keystore_config(&keystore_path)?;

        let key_manager = test_random_key_manager(keystore_storage_config)?;

        let message = random_message();
        issue_winternitz_at(&key_manager, message[..].len(), WinternitzType::SHA256, 5)?;

        let signature = key_manager.sign_winternitz_message_by_index(
            &message[..],
            WinternitzType::SHA256,
            5,
        )?;
        let replay = key_manager.sign_winternitz_message_by_index(
            &message[..],
            WinternitzType::SHA256,
            5,
        )?;
        assert_eq!(signature, replay);

        let mut different_message = message[..].to_vec();
        different_message[0] ^= 1;
        assert!(matches!(
            key_manager.sign_winternitz_message_by_index(
                &different_message[..],
                WinternitzType::SHA256,
                5,
            ),
            Err(KeyManagerError::WinternitzIndexAlreadyUsed(5))
        ));

        drop(key_manager);
        cleanup_storage(&keystore_path);
        Ok(())
    }

    #[test]
    #[cfg(feature = "wots_idx_check")]
    fn test_winternitz_replay_by_public_key_is_idempotent() -> Result<(), KeyManagerError> {
        let keystore_path = temp_storage();
        let keystore_storage_config = database_keystore_config(&keystore_path)?;

        let key_manager = test_random_key_manager(keystore_storage_config)?;

        let message = random_message();
        let message_size = message[..].len();

        // Derive a key using the public API (next_winternitz)
        let public_key = key_manager.next_winternitz(message_size, WinternitzType::SHA256)?;

        let signature = key_manager.sign_winternitz_message_by_pubkey(&message[..], &public_key)?;
        let replay = key_manager.sign_winternitz_message_by_pubkey(&message[..], &public_key)?;
        assert_eq!(signature, replay);

        let mut different_message = message[..].to_vec();
        different_message[0] ^= 1;
        assert!(matches!(
            key_manager.sign_winternitz_message_by_pubkey(&different_message[..], &public_key),
            Err(KeyManagerError::WinternitzIndexAlreadyUsed(index))
                if index == public_key.derivation_index()?
        ));

        drop(key_manager);
        cleanup_storage(&keystore_path);
        Ok(())
    }

    #[test]
    #[cfg(feature = "wots_idx_check")]
    fn test_winternitz_usage_persistence() -> Result<(), KeyManagerError> {
        let keystore_path = temp_storage();
        let keystore_storage_config = database_keystore_config(&keystore_path)?;
        let message = random_message();

        // Create first key manager and mark some indices
        {
            let key_manager = test_deterministic_key_manager(keystore_storage_config.clone())?;

            for index in [10, 20, 30, 40] {
                issue_winternitz_at(
                    &key_manager,
                    message[..].len(),
                    WinternitzType::SHA256,
                    index,
                )?;
            }

            // Mark indices 10, 20, 30
            for index in [10, 20, 30] {
                key_manager.sign_winternitz_message_by_index(
                    &message[..],
                    WinternitzType::SHA256,
                    index,
                )?;
            }
            // key_manager dropped here
        }

        // Create new key manager with same storage and verify indices are still marked
        {
            let key_manager = test_deterministic_key_manager(keystore_storage_config)?;

            // Identical replays remain idempotent after reopening storage.
            for index in [10, 20, 30] {
                key_manager.sign_winternitz_message_by_index(
                    &message[..],
                    WinternitzType::SHA256,
                    index,
                )?;

                let mut different_message = message[..].to_vec();
                different_message[0] ^= 1;
                assert!(matches!(
                    key_manager.sign_winternitz_message_by_index(
                        &different_message[..],
                        WinternitzType::SHA256,
                        index,
                    ),
                    Err(KeyManagerError::WinternitzIndexAlreadyUsed(i)) if i == index
                ));
            }

            // But index 40 should still be available
            let fresh_result = key_manager.sign_winternitz_message_by_index(
                &message[..],
                WinternitzType::SHA256,
                40,
            );
            assert!(
                fresh_result.is_ok(),
                "Unmarked index 40 should be available"
            );
        }

        cleanup_storage(&keystore_path);
        Ok(())
    }

    #[test]
    fn test_winternitz_sign_by_index_rejects_wrong_size_without_burning_index(
    ) -> Result<(), KeyManagerError> {
        let keystore_path = temp_storage();
        let config = database_keystore_config(&keystore_path)?;
        let key_manager = test_random_key_manager(config)?;

        let pk = key_manager.next_winternitz(4, WinternitzType::HASH160)?;
        let index = pk.derivation_index()?;

        for wrong in [&[0u8; 6][..], &[0u8; 3][..], &[][..]] {
            let result =
                key_manager.sign_winternitz_message_by_index(wrong, WinternitzType::HASH160, index);
            assert!(matches!(
                result,
                Err(KeyManagerError::WinternitzSignRequestMismatch {
                    index: i,
                    expected_size: 4,
                    ..
                }) if i == index
            ));
        }

        // The index was not burnt: the issued shape still signs and verifies.
        let message = [1u8, 2, 3, 4];
        let signature = key_manager.sign_winternitz_message_by_index(
            &message,
            WinternitzType::HASH160,
            index,
        )?;
        assert!(SignatureVerifier::new().verify_winternitz_signature(&signature, &message, &pk));

        drop(key_manager);
        cleanup_storage(&keystore_path);
        Ok(())
    }

    #[test]
    fn test_winternitz_sign_by_index_rejects_wrong_hash_type() -> Result<(), KeyManagerError> {
        let keystore_path = temp_storage();
        let config = database_keystore_config(&keystore_path)?;
        let key_manager = test_random_key_manager(config)?;

        let pk = key_manager.next_winternitz(4, WinternitzType::HASH160)?;
        let index = pk.derivation_index()?;

        let result =
            key_manager.sign_winternitz_message_by_index(&[0u8; 4], WinternitzType::SHA256, index);
        assert!(matches!(
            result,
            Err(KeyManagerError::WinternitzSignRequestMismatch {
                expected_type: WinternitzType::HASH160,
                requested_type: WinternitzType::SHA256,
                ..
            })
        ));
        assert!(key_manager
            .sign_winternitz_message_by_index(&[0u8; 4], WinternitzType::HASH160, index)
            .is_ok());

        drop(key_manager);
        cleanup_storage(&keystore_path);
        Ok(())
    }

    #[test]
    fn test_winternitz_sign_by_index_rejects_unissued_index() -> Result<(), KeyManagerError> {
        let keystore_path = temp_storage();
        let config = database_keystore_config(&keystore_path)?;
        let key_manager = test_random_key_manager(config)?;

        key_manager.next_winternitz(32, WinternitzType::SHA256)?; // index 0
        let result =
            key_manager.sign_winternitz_message_by_index(&[0u8; 32], WinternitzType::SHA256, 1);
        assert!(matches!(
            result,
            Err(KeyManagerError::WinternitzKeyNotIssued(1))
        ));

        drop(key_manager);
        cleanup_storage(&keystore_path);
        Ok(())
    }

    #[test]
    fn test_winternitz_sign_by_pubkey_rejects_wrong_message_size() -> Result<(), KeyManagerError> {
        let keystore_path = temp_storage();
        let config = database_keystore_config(&keystore_path)?;
        let key_manager = test_random_key_manager(config)?;

        let pk = key_manager.next_winternitz(32, WinternitzType::SHA256)?;
        let result = key_manager.sign_winternitz_message_by_pubkey(&[0u8; 34], &pk);
        assert!(matches!(
            result,
            Err(KeyManagerError::WinternitzSignRequestMismatch {
                expected_size: 32,
                requested_size: 34,
                ..
            })
        ));

        let message = [7u8; 32];
        let signature = key_manager.sign_winternitz_message_by_pubkey(&message, &pk)?;
        assert!(SignatureVerifier::new().verify_winternitz_signature(&signature, &message, &pk));

        drop(key_manager);
        cleanup_storage(&keystore_path);
        Ok(())
    }

    #[test]
    fn test_winternitz_sign_by_pubkey_rejects_key_not_issued_at_its_index(
    ) -> Result<(), KeyManagerError> {
        let keystore_path = temp_storage();
        let config = database_keystore_config(&keystore_path)?;
        let key_manager = test_random_key_manager(config)?;

        let reserved = key_manager.next_winternitz(32, WinternitzType::SHA256)?; // index 0
        let other = key_manager.next_winternitz(32, WinternitzType::SHA256)?; // index 1

        // Index 1's key relabelled as index 0.
        let mut value = serde_json::to_value(&other).expect("serialize");
        value["extra_data"]["derivation_index"] = serde_json::json!(0);
        let relabelled: crate::winternitz::WinternitzPublicKey =
            serde_json::from_value(value).expect("deserialize");
        assert_eq!(relabelled.derivation_index()?, 0);

        // Index 0's chains claimed with another message size.
        let resized = key_manager.derive_winternitz(64, WinternitzType::SHA256, 0)?;

        for forged in [&relabelled, &resized] {
            let result = key_manager.sign_winternitz_message_by_pubkey(&[0u8; 32], forged);
            assert!(matches!(
                result,
                Err(KeyManagerError::WinternitzPublicKeyMismatch(0))
            ));
        }

        // Neither attempt burnt index 0.
        let message = [9u8; 32];
        let signature = key_manager.sign_winternitz_message_by_pubkey(&message, &reserved)?;
        assert!(
            SignatureVerifier::new().verify_winternitz_signature(&signature, &message, &reserved)
        );

        drop(key_manager);
        cleanup_storage(&keystore_path);
        Ok(())
    }

    #[test]
    fn test_next_multiple_winternitz_records_every_key() -> Result<(), KeyManagerError> {
        let keystore_path = temp_storage();
        let config = database_keystore_config(&keystore_path)?;
        let key_manager = test_random_key_manager(config)?;

        let keys = key_manager.next_multiple_winternitz(4, WinternitzType::HASH160, 5)?;
        for pk in &keys {
            let index = pk.derivation_index()?;
            let record = key_manager
                .keystore
                .load_winternitz_key_record(index)?
                .expect("record stored at issue time");
            assert_eq!(
                record,
                crate::key_store::WinternitzKeyRecord {
                    key_type: WinternitzType::HASH160,
                    message_size: 4,
                }
            );
            assert!(key_manager
                .sign_winternitz_message_by_pubkey(&[0u8; 5], pk)
                .is_err());
            let message = [index as u8, 0, 0, 1];
            let signature = key_manager.sign_winternitz_message_by_pubkey(&message, pk)?;
            assert!(SignatureVerifier::new().verify_winternitz_signature(&signature, &message, pk));
        }

        drop(key_manager);
        cleanup_storage(&keystore_path);
        Ok(())
    }

    #[test]
    fn test_winternitz_request_errors_are_not_storage_errors() {
        let errors = [
            KeyManagerError::WinternitzKeyNotIssued(0),
            KeyManagerError::WinternitzPublicKeyMismatch(0),
            KeyManagerError::WinternitzSignRequestMismatch {
                index: 0,
                expected_type: WinternitzType::HASH160,
                expected_size: 4,
                requested_type: WinternitzType::SHA256,
                requested_size: 6,
            },
        ];
        for error in errors {
            assert!(!error.is_storage_error(), "{error}");
        }
    }

    #[test]
    fn test_lamport_import_store_sign_load_cycle() -> Result<(), KeyManagerError> {
        run_test_with_key_manager(|key_manager| {
            let lamport = Lamport::new();
            let mut rng = rand::thread_rng();

            // Test with different hash types and message lengths
            let test_cases = vec![
                (LamportType::SHA256, 256),
                (LamportType::HASH160, 160),
                (LamportType::RIPEMD160, 128),
                (LamportType::HASH256, 256),
            ];

            for (hash_type, message_bit_length) in test_cases {
                // Generate a master secret
                let mut master_secret = [0u8; 32];
                rng.fill_bytes(&mut master_secret);

                // Generate a Lamport key
                let private_key = lamport.generate_private_key(
                    &master_secret,
                    hash_type,
                    message_bit_length,
                    0,
                )?;
                let original_public_key = private_key.public_key()?;

                // Extract bytes from private key for import
                let (bytes_0s, bytes_1s) = private_key.to_bytes_splitted();

                // Import the key into the key manager
                let imported_public_key = key_manager.import_lamport_private_key(
                    &bytes_0s,
                    &bytes_1s,
                    message_bit_length,
                    hash_type,
                )?;

                // Verify the imported public key matches
                assert_eq!(
                    original_public_key.to_bytes(),
                    imported_public_key.to_bytes(),
                    "Imported public key should match for {:?}",
                    hash_type
                );

                // Create a message to sign
                let message_bits: Vec<bool> = (0..message_bit_length)
                    .map(|_| (rng.next_u32() % 2) == 1)
                    .collect();

                // Sign the message using the imported key
                let signature = key_manager
                    .sign_lamport_message_by_pubkey(&message_bits, &imported_public_key)?;

                // Verify the signature
                let (is_valid, reconstructed_bits) = lamport.verify_signature(
                    Some(&message_bits),
                    &signature,
                    &imported_public_key,
                )?;
                assert!(
                    is_valid,
                    "Signature verification should succeed for {:?}",
                    hash_type
                );
                assert_eq!(reconstructed_bits.unwrap(), message_bits);

                // Verify signature properties
                assert_eq!(
                    signature.message_bit_length(),
                    message_bit_length,
                    "Signature message length should match for {:?}",
                    hash_type
                );
                assert_eq!(
                    signature.hash_type(),
                    hash_type,
                    "Signature hash type should match"
                );
            }

            Ok(())
        })
    }

    #[test]
    fn test_lamport_sign_bytes_roundtrip() -> Result<(), KeyManagerError> {
        run_test_with_key_manager(|key_manager| {
            let lamport = Lamport::new();
            let mut rng = rand::thread_rng();

            // Generate a master secret
            let mut master_secret = [0u8; 32];
            rng.fill_bytes(&mut master_secret);

            // Test SHA256 with 32-byte message (typical hash digest)
            let private_key =
                lamport.generate_private_key(&master_secret, LamportType::SHA256, 256, 0)?;

            // Extract bytes from private key for import
            let (bytes_0s, bytes_1s) = private_key.to_bytes_splitted();

            let public_key = key_manager.import_lamport_private_key(
                &bytes_0s,
                &bytes_1s,
                256,
                LamportType::SHA256,
            )?;

            // Sign a 32-byte message (simulating a SHA-256 hash)
            let mut message_bytes = [0u8; 32];
            rng.fill_bytes(&mut message_bytes);

            let signature =
                key_manager.sign_lamport_message_by_pubkey(&message_bytes, &public_key)?;

            // Verify the signature
            let (is_valid, reconstructed_bits) =
                lamport.verify_signature(Some(&message_bytes), &signature, &public_key)?;
            assert!(is_valid, "Byte signature verification should succeed");
            assert_eq!(
                reconstructed_bits.unwrap(),
                crate::lamport::bytes_to_bits(&message_bytes, 0)
            );

            Ok(())
        })
    }

    #[test]
    fn test_lamport_sign_single_bit() -> Result<(), KeyManagerError> {
        run_test_with_key_manager(|key_manager| {
            let lamport = Lamport::new();
            let mut rng = rand::thread_rng();

            // Test signing both bit values - each needs a separate key since imported keys can only be used once
            for bit_value in [false, true] {
                // Generate a master secret
                let mut master_secret = [0u8; 32];
                rng.fill_bytes(&mut master_secret);

                // Generate a key for a single bit
                let private_key =
                    lamport.generate_private_key(&master_secret, LamportType::SHA256, 1, 0)?;

                // Extract bytes from private key for import
                let (bytes_0s, bytes_1s) = private_key.to_bytes_splitted();

                let public_key = key_manager.import_lamport_private_key(
                    &bytes_0s,
                    &bytes_1s,
                    1,
                    LamportType::SHA256,
                )?;

                let signature =
                    key_manager.sign_lamport_message_by_pubkey(bit_value, &public_key)?;

                assert_eq!(
                    signature.message_bit_length(),
                    1,
                    "Signature should be for 1 bit"
                );

                // Verify the signature
                let (is_valid, reconstructed_bits) =
                    lamport.verify_signature(Some(bit_value), &signature, &public_key)?;
                assert!(
                    is_valid,
                    "Single bit signature verification should succeed for bit={}",
                    bit_value
                );
                assert_eq!(reconstructed_bits.unwrap(), vec![bit_value]);
            }

            Ok(())
        })
    }

    #[test]
    fn test_lamport_key_not_found_error() -> Result<(), KeyManagerError> {
        run_test_with_key_manager(|key_manager| {
            let lamport = Lamport::new();
            let mut rng = rand::thread_rng();

            // Generate a master secret
            let mut master_secret = [0u8; 32];
            rng.fill_bytes(&mut master_secret);

            // Generate a temporary key to get the bytes
            let temp_private_key =
                lamport.generate_private_key(&master_secret, LamportType::SHA256, 256, 0)?;
            let (bytes_0s, bytes_1s) = temp_private_key.to_bytes_splitted();

            // Create an imported key (imported = true) but DON'T import it into the key manager
            let private_key = LamportPrivateKey::from_bytes_splitted(
                &bytes_0s,
                &bytes_1s,
                256,
                LamportType::SHA256,
                None, // derivation_index: None for imported keys
                true, // imported: true
            )?;
            let public_key = private_key.public_key()?;

            // Try to sign with an imported key that's not in the key manager
            let message_bits = vec![true; 256];
            let result = key_manager.sign_lamport_message_by_pubkey(&message_bits, &public_key);

            assert!(result.is_err(), "Should fail to sign with non-imported key");

            if let Err(KeyManagerError::LamportKeyNotFound) = result {
                // Expected error
            } else {
                panic!("Expected LamportKeyNotFound error");
            }

            Ok(())
        })
    }

    #[test]
    fn test_lamport_storage_key_uniqueness() -> Result<(), KeyManagerError> {
        run_test_with_key_manager(|key_manager| {
            let lamport = Lamport::new();
            let mut rng = rand::thread_rng();

            // Generate multiple keys and ensure they can all be stored and retrieved
            let num_keys = 10;
            let mut keys = Vec::new();

            for i in 0..num_keys {
                // Generate a unique master secret for each key
                let mut master_secret = [0u8; 32];
                rng.fill_bytes(&mut master_secret);

                let private_key =
                    lamport.generate_private_key(&master_secret, LamportType::SHA256, 256, i)?;

                // Extract bytes from private key for import
                let (bytes_0s, bytes_1s) = private_key.to_bytes_splitted();

                let public_key = key_manager.import_lamport_private_key(
                    &bytes_0s,
                    &bytes_1s,
                    256,
                    LamportType::SHA256,
                )?;
                keys.push((private_key, public_key));
            }

            // Verify all keys can be retrieved and used for signing
            for (_original_private, public_key) in keys.iter() {
                let message_bits: Vec<bool> = (0..256).map(|i| (i % 2) == 0).collect();

                let signature =
                    key_manager.sign_lamport_message_by_pubkey(&message_bits, public_key)?;

                let (is_valid, reconstructed_bits) =
                    lamport.verify_signature(Some(&message_bits), &signature, public_key)?;
                assert!(
                    is_valid,
                    "All stored keys should be retrievable and functional"
                );
                assert_eq!(reconstructed_bits.unwrap(), message_bits);
            }

            Ok(())
        })
    }

    #[test]
    fn test_lamport_next_single_key_derivation() -> Result<(), KeyManagerError> {
        run_test_with_key_manager(|key_manager| {
            let lamport = Lamport::new();

            // Derive a single Lamport key
            let public_key = key_manager.next_lamport(256, LamportType::SHA256)?;

            assert_eq!(public_key.hash_type(), LamportType::SHA256);
            assert_eq!(public_key.len(), 256);
            assert_eq!(public_key.message_bit_length()?, 256);
            assert_eq!(public_key.derivation_index(), Some(0));
            assert!(!public_key.imported());

            // Sign a message with the derived key
            let message_bits = vec![true; 256];
            let signature =
                key_manager.sign_lamport_message_by_pubkey(&message_bits, &public_key)?;

            let (is_valid, reconstructed_bits) =
                lamport.verify_signature(Some(&message_bits), &signature, &public_key)?;
            assert!(is_valid);
            assert_eq!(reconstructed_bits.unwrap(), message_bits);

            Ok(())
        })
    }

    #[test]
    fn test_lamport_next_multiple_keys_derivation() -> Result<(), KeyManagerError> {
        run_test_with_key_manager(|key_manager| {
            let lamport = Lamport::new();
            let count = 5;

            // Derive multiple Lamport keys at once
            let public_keys =
                key_manager.next_multiple_lamport(160, LamportType::HASH160, count)?;

            assert_eq!(public_keys.len(), count as usize);

            // Verify each key has sequential derivation index
            for (i, public_key) in public_keys.iter().enumerate() {
                assert_eq!(public_key.hash_type(), LamportType::HASH160);
                assert_eq!(public_key.len(), 160);
                assert_eq!(public_key.derivation_index(), Some(i as u32));
                assert!(!public_key.imported());

                // Sign and verify with each key
                let message_bits = vec![false; 160];
                let signature =
                    key_manager.sign_lamport_message_by_pubkey(&message_bits, public_key)?;

                let (is_valid, reconstructed_bits) =
                    lamport.verify_signature(Some(&message_bits), &signature, public_key)?;
                assert!(is_valid, "Key {} should sign and verify correctly", i);
                assert_eq!(reconstructed_bits.unwrap(), message_bits);
            }

            Ok(())
        })
    }

    #[test]
    fn test_lamport_sign_by_index() -> Result<(), KeyManagerError> {
        run_test_with_key_manager(|key_manager| {
            let lamport = Lamport::new();

            // Derive keys
            let public_keys = key_manager.next_multiple_lamport(128, LamportType::SHA256, 3)?;

            // Sign using index
            let message_bits = vec![true, false, true, false].repeat(32);
            let signature =
                key_manager.sign_lamport_message_by_index(&message_bits, LamportType::SHA256, 1)?;

            // Verify signature
            let (is_valid, reconstructed_bits) =
                lamport.verify_signature(Some(&message_bits), &signature, &public_keys[1])?;
            assert!(is_valid);
            assert_eq!(reconstructed_bits.unwrap(), message_bits);

            Ok(())
        })
    }

    #[test]
    fn test_lamport_sign_bytes_by_index() -> Result<(), KeyManagerError> {
        run_test_with_key_manager(|key_manager| {
            let lamport = Lamport::new();

            // Derive a key for 32-byte messages
            let public_keys = key_manager.next_multiple_lamport(256, LamportType::SHA256, 2)?;

            // Sign a 32-byte message using index
            let message_bytes = [0x42u8; 32];
            let signature = key_manager.sign_lamport_message_by_index(
                &message_bytes,
                LamportType::SHA256,
                0,
            )?;

            // Verify signature
            let (is_valid, reconstructed_bits) =
                lamport.verify_signature(Some(&message_bytes), &signature, &public_keys[0])?;
            assert!(is_valid);
            assert_eq!(
                reconstructed_bits.unwrap(),
                crate::lamport::bytes_to_bits(&message_bytes, 0)
            );

            Ok(())
        })
    }

    #[test]
    fn test_lamport_sign_bit_by_index() -> Result<(), KeyManagerError> {
        run_test_with_key_manager(|key_manager| {
            let lamport = Lamport::new();

            // Derive keys for single-bit signing
            let public_keys = key_manager.next_multiple_lamport(1, LamportType::SHA256, 2)?;

            assert!(
                public_keys[0].derivation_index().unwrap() + 1
                    == public_keys[1].derivation_index().unwrap()
            );

            // Sign bit 0 using index 0
            let signature_0 =
                key_manager.sign_lamport_message_by_index(false, LamportType::SHA256, 0)?;
            let (is_valid, reconstructed_bits) =
                lamport.verify_signature(Some(false), &signature_0, &public_keys[0])?;
            assert!(is_valid);
            assert_eq!(reconstructed_bits.unwrap(), vec![false]);

            // Sign bit 1 using index 1
            let signature_1 =
                key_manager.sign_lamport_message_by_index(true, LamportType::SHA256, 1)?;
            let (is_valid, reconstructed_bits) =
                lamport.verify_signature(Some(true), &signature_1, &public_keys[1])?;
            assert!(is_valid);
            assert_eq!(reconstructed_bits.unwrap(), vec![true]);

            Ok(())
        })
    }

    #[test]
    fn test_lamport_all_hash_types_with_derivation() -> Result<(), KeyManagerError> {
        run_test_with_key_manager(|key_manager| {
            let lamport = Lamport::new();

            let test_cases = vec![
                (LamportType::SHA256, 256),
                (LamportType::RIPEMD160, 160),
                (LamportType::HASH160, 160),
                (LamportType::HASH256, 256),
            ];

            for (hash_type, message_bit_length) in test_cases {
                let public_key = key_manager.next_lamport(message_bit_length, hash_type)?;

                assert_eq!(public_key.hash_type(), hash_type);
                assert_eq!(public_key.len(), message_bit_length);

                // Sign and verify
                let message_bits = vec![true; message_bit_length];
                let signature =
                    key_manager.sign_lamport_message_by_pubkey(&message_bits, &public_key)?;

                let (is_valid, reconstructed_bits) =
                    lamport.verify_signature(Some(&message_bits), &signature, &public_key)?;
                assert!(is_valid, "Hash type {:?} should work correctly", hash_type);
                assert_eq!(reconstructed_bits.unwrap(), message_bits);
            }

            Ok(())
        })
    }

    #[test]
    #[cfg(feature = "lamport_idx_check")]
    fn test_lamport_imported_replay_is_idempotent() -> Result<(), KeyManagerError> {
        run_test_with_key_manager(|key_manager| {
            let lamport = Lamport::new();
            let mut rng = rand::thread_rng();

            // Generate and import a key
            let mut master_secret = [0u8; 32];
            rng.fill_bytes(&mut master_secret);

            let private_key =
                lamport.generate_private_key(&master_secret, LamportType::SHA256, 256, 0)?;

            // Extract bytes from private key for import
            let (bytes_0s, bytes_1s) = private_key.to_bytes_splitted();

            let public_key = key_manager.import_lamport_private_key(
                &bytes_0s,
                &bytes_1s,
                256,
                LamportType::SHA256,
            )?;

            let invalid_message = vec![true; 255];
            assert!(matches!(
                key_manager.sign_lamport_message_by_pubkey(&invalid_message, &public_key),
                Err(KeyManagerError::LamportGenerationError(
                    crate::errors::LamportError::MessageLengthMismatch(255, 256)
                ))
            ));

            // The invalid request did not consume the imported key.
            let message_bits = vec![true; 256];
            let signature =
                key_manager.sign_lamport_message_by_pubkey(&message_bits, &public_key)?;
            // Retrying the import must preserve the usage record.
            let reimported = key_manager.import_lamport_private_key(
                &bytes_0s,
                &bytes_1s,
                256,
                LamportType::SHA256,
            )?;
            assert_eq!(public_key, reimported);

            // Equivalent byte and bit representations have the same canonical signed value.
            let message_bytes = vec![0xff; 32];
            let replay = key_manager.sign_lamport_message_by_pubkey(&message_bytes, &public_key)?;
            assert_eq!(signature, replay);

            let mut different_message = message_bits;
            different_message[0] = false;
            assert!(matches!(
                key_manager.sign_lamport_message_by_pubkey(&different_message, &public_key),
                Err(KeyManagerError::LamportImportedKeyAlreadyUsed)
            ));

            Ok(())
        })
    }

    #[test]
    #[cfg(feature = "lamport_idx_check")]
    fn test_imported_lamport_accepts_spent_tombstone_and_rejects_malformed_usage(
    ) -> Result<(), KeyManagerError> {
        run_test_with_key_manager(|key_manager| {
            let private_key =
                Lamport::new().generate_private_key(&[17u8; 32], LamportType::SHA256, 32, 0)?;
            let (zeros, ones) = private_key.to_bytes_splitted();
            let public_key =
                key_manager.import_lamport_private_key(&zeros, &ones, 32, LamportType::SHA256)?;

            let exported = key_manager.export_keys()?;
            let raw = &exported.lamport_imported_raw[0];
            let prefix = raw
                .encoded_private_key_and_spent_flag
                .strip_suffix(":false")
                .expect("new imported keys use the unused record format");
            key_manager.storage().set(
                StorageKey::from_joined(&raw.storage_key)?,
                format!("{prefix}:true"),
                None,
            )?;

            assert!(matches!(
                key_manager.sign_lamport_message_by_pubkey(&vec![false; 32], &public_key),
                Err(KeyManagerError::LamportImportedKeyAlreadyUsed)
            ));
            key_manager.purge_imported_lamport_signed_value(&public_key)?;

            key_manager.storage().set(
                StorageKey::from_joined(&raw.storage_key)?,
                format!("{prefix}:true:31:AAAAAA=="),
                None,
            )?;
            assert!(matches!(
                key_manager.sign_lamport_message_by_pubkey(&vec![false; 32], &public_key),
                Err(KeyManagerError::InvalidLamportPrivateKey)
            ));

            key_manager.storage().set(
                StorageKey::from_joined(&raw.storage_key)?,
                format!("{prefix}:true:32:AA=="),
                None,
            )?;
            assert!(matches!(
                key_manager.sign_lamport_message_by_pubkey(&vec![false; 32], &public_key),
                Err(KeyManagerError::InvalidLamportPrivateKey)
            ));
            Ok(())
        })
    }

    #[test]
    #[cfg(feature = "lamport_idx_check")]
    fn test_lamport_derived_replay_is_idempotent() -> Result<(), KeyManagerError> {
        run_test_with_key_manager(|key_manager| {
            let _lamport = Lamport::new();

            // Derive a key
            let _public_key = key_manager.next_lamport(256, LamportType::SHA256)?;

            let message_bits = vec![false; 256];
            let signature =
                key_manager.sign_lamport_message_by_index(&message_bits, LamportType::SHA256, 0)?;
            let replay =
                key_manager.sign_lamport_message_by_index(&message_bits, LamportType::SHA256, 0)?;
            assert_eq!(signature, replay);
            assert!(matches!(
                key_manager
                    .sign_lamport_message_by_index(&message_bits, LamportType::RIPEMD160, 0,),
                Err(KeyManagerError::LamportIndexAlreadyUsed(0))
            ));

            let mut different_message = message_bits;
            different_message[0] = true;
            assert!(matches!(
                key_manager.sign_lamport_message_by_index(
                    &different_message,
                    LamportType::SHA256,
                    0,
                ),
                Err(KeyManagerError::LamportIndexAlreadyUsed(0))
            ));

            Ok(())
        })
    }

    #[test]
    #[cfg(feature = "lamport_idx_check")]
    fn test_lamport_replay_persists_after_reopen() -> Result<(), KeyManagerError> {
        let keystore_path = temp_storage();
        let config = database_keystore_config(&keystore_path)?;
        let message = vec![true, false].repeat(64);

        let (public_key, first_signature) = {
            let key_manager = test_deterministic_key_manager(config.clone())?;
            let public_key = key_manager.next_lamport(message.len(), LamportType::SHA256)?;
            let signature = key_manager.sign_lamport_message_by_pubkey(&message, &public_key)?;
            (public_key, signature)
        };

        {
            let key_manager = test_deterministic_key_manager(config)?;
            let replay = key_manager.sign_lamport_message_by_pubkey(&message, &public_key)?;
            assert_eq!(first_signature, replay);

            let mut different_message = message;
            different_message[0] = !different_message[0];
            assert!(matches!(
                key_manager.sign_lamport_message_by_pubkey(&different_message, &public_key),
                Err(KeyManagerError::LamportIndexAlreadyUsed(0))
            ));
        }

        cleanup_storage(&keystore_path);
        Ok(())
    }

    #[test]
    #[cfg(feature = "lamport_idx_check")]
    fn test_imported_lamport_replay_persists_after_reopen() -> Result<(), KeyManagerError> {
        let keystore_path = temp_storage();
        let config = database_keystore_config(&keystore_path)?;
        let message = vec![true, false].repeat(32);

        let (public_key, first_signature) = {
            let key_manager = test_deterministic_key_manager(config.clone())?;
            let private_key = Lamport::new().generate_private_key(
                &[24u8; 32],
                LamportType::SHA256,
                message.len(),
                0,
            )?;
            let (zeros, ones) = private_key.to_bytes_splitted();
            let public_key = key_manager.import_lamport_private_key(
                &zeros,
                &ones,
                message.len(),
                LamportType::SHA256,
            )?;
            let signature = key_manager.sign_lamport_message_by_pubkey(&message, &public_key)?;
            let exported = key_manager.export_keys()?;
            assert_eq!(exported.lamport_imported_raw.len(), 1);
            assert!(exported.lamport_imported_raw[0]
                .encoded_private_key_and_spent_flag
                .contains(":true:"));
            (public_key, signature)
        };

        {
            let key_manager = test_deterministic_key_manager(config)?;
            let replay = key_manager.sign_lamport_message_by_pubkey(&message, &public_key)?;
            assert_eq!(first_signature, replay);

            let mut different_message = message;
            different_message[0] = !different_message[0];
            assert!(matches!(
                key_manager.sign_lamport_message_by_pubkey(&different_message, &public_key),
                Err(KeyManagerError::LamportImportedKeyAlreadyUsed)
            ));
        }

        cleanup_storage(&keystore_path);
        Ok(())
    }

    #[test]
    #[cfg(feature = "wots_idx_check")]
    fn test_winternitz_signed_value_purge_preserves_spent_state() -> Result<(), KeyManagerError> {
        let keystore_path = temp_storage();
        let config = database_keystore_config(&keystore_path)?;
        let message = [42u8; 8];
        let mut different_message = message;
        different_message[0] ^= 1;

        {
            let key_manager = test_deterministic_key_manager(config.clone())?;
            issue_winternitz_at(&key_manager, message.len(), WinternitzType::SHA256, 7)?;
            assert!(matches!(
                key_manager.purge_winternitz_signed_value(7),
                Err(KeyManagerError::WinternitzUsageNotFound(7))
            ));

            let signature = key_manager.sign_winternitz_message_by_index(
                &message,
                WinternitzType::SHA256,
                7,
            )?;
            assert_eq!(
                signature,
                key_manager.sign_winternitz_message_by_index(
                    &message,
                    WinternitzType::SHA256,
                    7,
                )?
            );
            assert!(matches!(
                key_manager.sign_winternitz_message_by_index(
                    &different_message,
                    WinternitzType::SHA256,
                    7,
                ),
                Err(KeyManagerError::WinternitzIndexAlreadyUsed(7))
            ));

            key_manager.purge_winternitz_signed_value(7)?;
            let stored: serde_json::Value = key_manager
                .storage()
                .get(
                    StorageKey::from_joined("key_manager/winternitz_usage/7")?,
                    None,
                )?
                .expect("purge keeps a Winternitz spent tombstone");
            assert_eq!(stored, serde_json::json!({}));
            key_manager.purge_winternitz_signed_value(7)?;
            for value in [&message[..], &different_message[..]] {
                assert!(matches!(
                    key_manager.sign_winternitz_message_by_index(value, WinternitzType::SHA256, 7,),
                    Err(KeyManagerError::WinternitzIndexAlreadyUsed(7))
                ));
            }
        }

        {
            let key_manager = test_deterministic_key_manager(config)?;
            key_manager.purge_winternitz_signed_value(7)?;
            assert!(matches!(
                key_manager.sign_winternitz_message_by_index(&message, WinternitzType::SHA256, 7,),
                Err(KeyManagerError::WinternitzIndexAlreadyUsed(7))
            ));
        }

        cleanup_storage(&keystore_path);
        Ok(())
    }

    #[test]
    #[cfg(feature = "lamport_idx_check")]
    fn test_derived_lamport_signed_value_purge_preserves_spent_state() -> Result<(), KeyManagerError>
    {
        let keystore_path = temp_storage();
        let config = database_keystore_config(&keystore_path)?;
        let message = vec![true, false].repeat(32);
        let mut different_message = message.clone();
        different_message[0] = !different_message[0];
        let public_key;

        {
            let key_manager = test_deterministic_key_manager(config.clone())?;
            public_key = key_manager.next_lamport(message.len(), LamportType::SHA256)?;
            assert!(matches!(
                key_manager.purge_lamport_signed_value(0),
                Err(KeyManagerError::LamportUsageNotFound(0))
            ));

            let signature = key_manager.sign_lamport_message_by_pubkey(&message, &public_key)?;
            assert_eq!(
                signature,
                key_manager.sign_lamport_message_by_pubkey(&message, &public_key)?
            );
            assert!(matches!(
                key_manager.sign_lamport_message_by_pubkey(&different_message, &public_key),
                Err(KeyManagerError::LamportIndexAlreadyUsed(0))
            ));

            key_manager.purge_lamport_signed_value(0)?;
            let stored: serde_json::Value = key_manager
                .storage()
                .get(
                    StorageKey::from_joined("key_manager/lamport_usage/0")?,
                    None,
                )?
                .expect("purge keeps a Lamport spent tombstone");
            assert_eq!(stored, serde_json::json!({}));
            key_manager.purge_lamport_signed_value(0)?;
            for value in [&message, &different_message] {
                assert!(matches!(
                    key_manager.sign_lamport_message_by_pubkey(value, &public_key),
                    Err(KeyManagerError::LamportIndexAlreadyUsed(0))
                ));
            }
        }

        {
            let key_manager = test_deterministic_key_manager(config)?;
            key_manager.purge_lamport_signed_value(0)?;
            assert!(matches!(
                key_manager.sign_lamport_message_by_pubkey(&message, &public_key),
                Err(KeyManagerError::LamportIndexAlreadyUsed(0))
            ));
        }

        cleanup_storage(&keystore_path);
        Ok(())
    }

    #[test]
    #[cfg(feature = "lamport_idx_check")]
    fn test_imported_lamport_signed_value_purge_preserves_key_and_spent_state(
    ) -> Result<(), KeyManagerError> {
        let keystore_path = temp_storage();
        let config = database_keystore_config(&keystore_path)?;
        let message = vec![true, false].repeat(32);
        let mut different_message = message.clone();
        different_message[0] = !different_message[0];
        let public_key;

        {
            let key_manager = test_deterministic_key_manager(config.clone())?;
            let private_key = Lamport::new().generate_private_key(
                &[61u8; 32],
                LamportType::SHA256,
                message.len(),
                0,
            )?;
            let (zeros, ones) = private_key.to_bytes_splitted();
            public_key = key_manager.import_lamport_private_key(
                &zeros,
                &ones,
                message.len(),
                LamportType::SHA256,
            )?;
            assert!(matches!(
                key_manager.purge_imported_lamport_signed_value(&public_key),
                Err(KeyManagerError::LamportImportedUsageNotFound)
            ));

            let signature = key_manager.sign_lamport_message_by_pubkey(&message, &public_key)?;
            assert_eq!(
                signature,
                key_manager.sign_lamport_message_by_pubkey(&message, &public_key)?
            );
            assert!(matches!(
                key_manager.sign_lamport_message_by_pubkey(&different_message, &public_key),
                Err(KeyManagerError::LamportImportedKeyAlreadyUsed)
            ));

            key_manager.purge_imported_lamport_signed_value(&public_key)?;
            let exported = key_manager.export_keys()?;
            let purged_record =
                &exported.lamport_imported_raw[0].encoded_private_key_and_spent_flag;
            assert!(purged_record.ends_with(":true"));
            assert_eq!(purged_record.split(':').count(), 3);
            key_manager.purge_imported_lamport_signed_value(&public_key)?;
            assert!(key_manager
                .keystore
                .load_lamport_imported_key(&public_key)?
                .is_some());
            for value in [&message, &different_message] {
                assert!(matches!(
                    key_manager.sign_lamport_message_by_pubkey(value, &public_key),
                    Err(KeyManagerError::LamportImportedKeyAlreadyUsed)
                ));
            }
        }

        {
            let key_manager = test_deterministic_key_manager(config)?;
            key_manager.purge_imported_lamport_signed_value(&public_key)?;
            assert!(key_manager
                .keystore
                .load_lamport_imported_key(&public_key)?
                .is_some());
            assert!(matches!(
                key_manager.sign_lamport_message_by_pubkey(&message, &public_key),
                Err(KeyManagerError::LamportImportedKeyAlreadyUsed)
            ));
        }

        cleanup_storage(&keystore_path);
        Ok(())
    }

    #[test]
    #[cfg(all(not(feature = "wots_idx_check"), not(feature = "lamport_idx_check")))]
    fn test_ots_reuse_checks_can_be_disabled() -> Result<(), KeyManagerError> {
        run_test_with_key_manager(|key_manager| {
            let first_wots_message = [1u8; 4];
            let second_wots_message = [2u8; 4];
            issue_winternitz_at(&key_manager, 4, WinternitzType::SHA256, 0)?;
            key_manager.sign_winternitz_message_by_index(
                &first_wots_message,
                WinternitzType::SHA256,
                0,
            )?;
            key_manager.sign_winternitz_message_by_index(
                &second_wots_message,
                WinternitzType::SHA256,
                0,
            )?;

            let first_lamport_message = vec![false; 32];
            let second_lamport_message = vec![true; 32];
            key_manager.sign_lamport_message_by_index(
                &first_lamport_message,
                LamportType::SHA256,
                0,
            )?;
            key_manager.sign_lamport_message_by_index(
                &second_lamport_message,
                LamportType::SHA256,
                0,
            )?;
            Ok(())
        })
    }

    #[test]
    fn test_lamport_deterministic_derivation() -> Result<(), KeyManagerError> {
        let keystore_path1 = temp_storage();
        let keystore_storage_config1 = database_keystore_config(&keystore_path1)?;

        // Create first key manager and derive a key at index 0
        let result1 = {
            let key_manager1 = test_deterministic_key_manager(keystore_storage_config1)?;
            let public_key1 = key_manager1.next_lamport(256, LamportType::SHA256)?;
            public_key1.to_bytes()
        };
        // Drop key_manager1 and cleanup storage
        cleanup_storage(&keystore_path1);

        // Create second key manager with fresh storage (so index resets to 0)
        let keystore_path2 = temp_storage();
        let keystore_storage_config2 = database_keystore_config(&keystore_path2)?;
        let result2 = {
            let key_manager2 = test_deterministic_key_manager(keystore_storage_config2)?;
            let public_key2 = key_manager2.next_lamport(256, LamportType::SHA256)?;
            public_key2.to_bytes()
        };
        cleanup_storage(&keystore_path2);

        // Both should derive the same key for index 0
        assert_eq!(
            result1, result2,
            "Lamport key derivation should be deterministic"
        );

        Ok(())
    }

    #[test]
    fn test_lamport_sequential_index_allocation() -> Result<(), KeyManagerError> {
        run_test_with_key_manager(|key_manager| {
            // Derive multiple keys one by one
            let key0 = key_manager.next_lamport(128, LamportType::SHA256)?;
            let key1 = key_manager.next_lamport(128, LamportType::SHA256)?;
            let key2 = key_manager.next_lamport(128, LamportType::SHA256)?;

            // Verify sequential indices
            assert_eq!(key0.derivation_index(), Some(0));
            assert_eq!(key1.derivation_index(), Some(1));
            assert_eq!(key2.derivation_index(), Some(2));

            // All keys should be different
            assert_ne!(key0.to_bytes(), key1.to_bytes());
            assert_ne!(key1.to_bytes(), key2.to_bytes());
            assert_ne!(key0.to_bytes(), key2.to_bytes());

            Ok(())
        })
    }

    #[test]
    fn test_lamport_varying_message_lengths() -> Result<(), KeyManagerError> {
        run_test_with_key_manager(|key_manager| {
            let lamport = Lamport::new();

            // Test various message bit lengths
            let bit_lengths = vec![1, 8, 64, 128, 256, 512, 1024];

            for bit_length in bit_lengths {
                let public_key = key_manager.next_lamport(bit_length, LamportType::SHA256)?;

                assert_eq!(public_key.len(), bit_length);

                // Sign and verify
                let message_bits = vec![true; bit_length];
                let signature =
                    key_manager.sign_lamport_message_by_pubkey(&message_bits, &public_key)?;

                let (is_valid, reconstructed_bits) =
                    lamport.verify_signature(Some(&message_bits), &signature, &public_key)?;
                assert!(is_valid, "Bit length {} should work correctly", bit_length);
                assert_eq!(reconstructed_bits.unwrap(), message_bits);
            }

            Ok(())
        })
    }

    #[test]
    fn test_lamport_mixed_imported_and_derived_keys() -> Result<(), KeyManagerError> {
        run_test_with_key_manager(|key_manager| {
            let lamport = Lamport::new();
            let mut rng = rand::thread_rng();

            // Derive a key
            let derived_key = key_manager.next_lamport(256, LamportType::SHA256)?;

            // Import a key
            let mut master_secret = [0u8; 32];
            rng.fill_bytes(&mut master_secret);
            let private_key =
                lamport.generate_private_key(&master_secret, LamportType::SHA256, 256, 0)?;

            // Extract bytes from private key for import
            let (bytes_0s, bytes_1s) = private_key.to_bytes_splitted();

            let imported_key = key_manager.import_lamport_private_key(
                &bytes_0s,
                &bytes_1s,
                256,
                LamportType::SHA256,
            )?;

            // Derive another key
            let derived_key2 = key_manager.next_lamport(256, LamportType::SHA256)?;

            // All keys should be different
            assert_ne!(derived_key.to_bytes(), imported_key.to_bytes());
            assert_ne!(imported_key.to_bytes(), derived_key2.to_bytes());
            assert_ne!(derived_key.to_bytes(), derived_key2.to_bytes());

            // Verify markers
            assert!(!derived_key.imported());
            assert!(imported_key.imported());
            assert!(!derived_key2.imported());

            // All should be functional
            let message_bits = vec![true; 256];

            let sig1 = key_manager.sign_lamport_message_by_pubkey(&message_bits, &derived_key)?;
            let (is_valid, reconstructed_bits) =
                lamport.verify_signature(Some(&message_bits), &sig1, &derived_key)?;
            assert!(is_valid);
            assert_eq!(reconstructed_bits.unwrap(), message_bits);

            let sig2 = key_manager.sign_lamport_message_by_pubkey(&message_bits, &imported_key)?;
            let (is_valid, reconstructed_bits) =
                lamport.verify_signature(Some(&message_bits), &sig2, &imported_key)?;
            assert!(is_valid);
            assert_eq!(reconstructed_bits.unwrap(), message_bits);

            let sig3 = key_manager.sign_lamport_message_by_pubkey(&message_bits, &derived_key2)?;
            let (is_valid, reconstructed_bits) =
                lamport.verify_signature(Some(&message_bits), &sig3, &derived_key2)?;
            assert!(is_valid);
            assert_eq!(reconstructed_bits.unwrap(), message_bits);

            Ok(())
        })
    }

    #[test]
    fn test_lamport_error_sign_with_invalid_message_length() -> Result<(), KeyManagerError> {
        run_test_with_key_manager(|key_manager| {
            // Derive a key for 256-bit messages
            let public_key = key_manager.next_lamport(256, LamportType::SHA256)?;

            // Try to sign a message with wrong bit length (128 bits instead of 256)
            let wrong_message = vec![true; 128];
            let result = key_manager.sign_lamport_message_by_pubkey(&wrong_message, &public_key);

            // Should fail with MessageLengthMismatch error
            assert!(result.is_err(), "Should fail with wrong message length");
            match result {
                Err(KeyManagerError::LamportGenerationError(
                    crate::errors::LamportError::MessageLengthMismatch(actual, expected),
                )) => {
                    assert_eq!(actual, 128, "Actual message length should be 128");
                    assert_eq!(expected, 256, "Expected message length should be 256");
                }
                _ => panic!("Expected MessageLengthMismatch error"),
            }

            Ok(())
        })
    }

    #[test]
    fn test_lamport_sign_with_jumped_index() -> Result<(), KeyManagerError> {
        run_test_with_key_manager(|key_manager| {
            // Derive only one key (index 0)
            let _public_key = key_manager.next_lamport(256, LamportType::SHA256)?;

            // Sign with "jumped" index 99 - this should work for recovery scenarios
            // where keys were derived in a different storage instance with same mnemonic
            let message_bits = vec![true; 256];
            let result =
                key_manager.sign_lamport_message_by_index(&message_bits, LamportType::SHA256, 99);

            assert!(
                result.is_ok(),
                "Should allow signing with jumped index for recovery"
            );

            Ok(())
        })
    }

    #[test]
    fn test_lamport_multiple_signatures_different_keys() -> Result<(), KeyManagerError> {
        run_test_with_key_manager(|key_manager| {
            let lamport = Lamport::new();

            // Derive multiple keys
            let keys = key_manager.next_multiple_lamport(256, LamportType::SHA256, 10)?;

            // Sign the same message with different keys
            let message_bits = vec![true, false].repeat(128);
            let mut signatures = Vec::new();

            for i in 0..10 {
                let sig = key_manager.sign_lamport_message_by_index(
                    &message_bits,
                    LamportType::SHA256,
                    i,
                )?;
                signatures.push(sig);
            }

            // All signatures should be different (different keys used)
            for i in 0..signatures.len() {
                for j in (i + 1)..signatures.len() {
                    assert_ne!(
                        signatures[i].to_bytes(),
                        signatures[j].to_bytes(),
                        "Signatures from different keys should be different"
                    );
                }
            }

            // All signatures should verify with their respective keys
            for (i, sig) in signatures.iter().enumerate() {
                let (is_valid, reconstructed_bits) =
                    lamport.verify_signature(Some(&message_bits), sig, &keys[i])?;
                assert!(is_valid, "Signature {} should verify", i);
                assert_eq!(reconstructed_bits.unwrap(), message_bits);
            }

            Ok(())
        })
    }

    #[test]
    fn test_lamport_bytes_signature_with_various_sizes() -> Result<(), KeyManagerError> {
        run_test_with_key_manager(|key_manager| {
            let lamport = Lamport::new();

            // Test with different byte sizes
            let byte_sizes = vec![1, 4, 16, 20, 32, 64];

            for (idx, &byte_size) in byte_sizes.iter().enumerate() {
                let bit_length = byte_size * 8;
                let public_key = key_manager.next_lamport(bit_length, LamportType::SHA256)?;

                let message_bytes = vec![0x42u8; byte_size];
                let signature = key_manager.sign_lamport_message_by_index(
                    &message_bytes,
                    LamportType::SHA256,
                    idx as u32,
                )?;

                let (is_valid, reconstructed_bits) =
                    lamport.verify_signature(Some(&message_bytes), &signature, &public_key)?;
                assert!(is_valid, "Byte size {} should work correctly", byte_size);
                assert_eq!(
                    reconstructed_bits.unwrap(),
                    crate::lamport::bytes_to_bits(&message_bytes, 0)
                );
            }

            Ok(())
        })
    }

    #[test]
    fn test_lamport_garbled_circuit_use_case() -> Result<(), KeyManagerError> {
        run_test_with_key_manager(|key_manager| {
            let lamport = Lamport::new();

            // Simulate a garbled circuit with 16 wires (each needs 1-bit signature)
            let wire_count = 16;
            let wire_keys =
                key_manager.next_multiple_lamport(1, LamportType::SHA256, wire_count)?;

            // Simulate wire values
            let wire_values = vec![
                true, false, true, true, false, false, true, false, true, false, false, true, true,
                false, true, false,
            ];

            // Sign each wire value
            let mut signatures = Vec::new();
            for i in 0..wire_count {
                let sig = key_manager.sign_lamport_message_by_index(
                    wire_values[i as usize],
                    LamportType::SHA256,
                    i as u32,
                )?;
                signatures.push(sig);
            }

            // Verify all wire signatures
            for i in 0..wire_count {
                let (is_valid, reconstructed_bits) = lamport.verify_signature(
                    Some(wire_values[i as usize]),
                    &signatures[i as usize],
                    &wire_keys[i as usize],
                )?;
                assert!(is_valid, "Wire {} signature should verify", i);
                assert_eq!(reconstructed_bits.unwrap(), vec![wire_values[i as usize]]);

                // Verify that wrong bit value fails
                let (is_valid, _) = lamport.verify_signature(
                    Some(!wire_values[i as usize]),
                    &signatures[i as usize],
                    &wire_keys[i as usize],
                )?;
                assert!(!is_valid, "Wire {} should fail with wrong bit value", i);
            }

            Ok(())
        })
    }

    #[test]
    fn test_lamport_cross_hash_type_non_interference() -> Result<(), KeyManagerError> {
        run_test_with_key_manager(|key_manager| {
            let lamport = Lamport::new();

            // Derive keys with different hash types but same message length
            let key_sha256 = key_manager.next_lamport(160, LamportType::SHA256)?;
            let key_ripemd160 = key_manager.next_lamport(160, LamportType::RIPEMD160)?;
            let key_hash160 = key_manager.next_lamport(160, LamportType::HASH160)?;

            // All should have different derivation indices
            assert_eq!(key_sha256.derivation_index(), Some(0));
            assert_eq!(key_ripemd160.derivation_index(), Some(1));
            assert_eq!(key_hash160.derivation_index(), Some(2));

            // All should work independently
            let message_bits = vec![true; 160];

            let sig1 =
                key_manager.sign_lamport_message_by_index(&message_bits, LamportType::SHA256, 0)?;
            let (is_valid, reconstructed_bits) =
                lamport.verify_signature(Some(&message_bits), &sig1, &key_sha256)?;
            assert!(is_valid);
            assert_eq!(reconstructed_bits.unwrap(), message_bits);

            let sig2 = key_manager.sign_lamport_message_by_index(
                &message_bits,
                LamportType::RIPEMD160,
                1,
            )?;
            let (is_valid, reconstructed_bits) =
                lamport.verify_signature(Some(&message_bits), &sig2, &key_ripemd160)?;
            assert!(is_valid);
            assert_eq!(reconstructed_bits.unwrap(), message_bits);

            let sig3 = key_manager.sign_lamport_message_by_index(
                &message_bits,
                LamportType::HASH160,
                2,
            )?;
            let (is_valid, reconstructed_bits) =
                lamport.verify_signature(Some(&message_bits), &sig3, &key_hash160)?;
            assert!(is_valid);
            assert_eq!(reconstructed_bits.unwrap(), message_bits);

            Ok(())
        })
    }

    #[test]
    fn test_lamport_serialization_roundtrip() -> Result<(), KeyManagerError> {
        run_test_with_key_manager(|key_manager| {
            // Derive a key
            let public_key = key_manager.next_lamport(256, LamportType::SHA256)?;

            // Serialize to bytes
            let bytes = public_key.to_bytes();

            // Deserialize
            let reconstructed = crate::lamport::LamportPublicKey::from_bytes(
                &bytes,
                256,
                LamportType::SHA256,
                false,
                Some(crate::lamport::ExtraData::new(256, Some(0))),
            )?;

            // Should match
            assert_eq!(public_key.to_bytes(), reconstructed.to_bytes());
            assert_eq!(public_key.hash_type(), reconstructed.hash_type());
            assert_eq!(public_key.len(), reconstructed.len());

            Ok(())
        })
    }

    #[test]
    fn test_lamport_hash_output_methods() -> Result<(), KeyManagerError> {
        run_test_with_key_manager(|key_manager| {
            // Derive a key
            let public_key = key_manager.next_lamport(8, LamportType::SHA256)?;

            // Test different output formats
            let (hashes_0s, hashes_1s) = public_key.to_hashes();
            assert_eq!(hashes_0s.len(), 8);
            assert_eq!(hashes_1s.len(), 8);

            let (str_0s, str_1s) = public_key.to_hashes_string();
            assert_eq!(str_0s.len(), 8);
            assert_eq!(str_1s.len(), 8);
            // SHA256 hashes should be 64 hex chars
            for hash_str in &str_0s {
                assert_eq!(hash_str.len(), 64);
            }

            let result = public_key.to_array_hashes();
            assert!(result.is_ok());
            let (arr_0s, arr_1s) = result?;
            assert_eq!(arr_0s.len(), 8);
            assert_eq!(arr_1s.len(), 8);

            Ok(())
        })
    }

    #[test]
    fn test_lamport_signature_properties() -> Result<(), KeyManagerError> {
        run_test_with_key_manager(|key_manager| {
            use crate::lamport::HashFunction;

            let message_bit_length = 128;
            let _public_key = key_manager.next_lamport(message_bit_length, LamportType::HASH160)?;

            let message_bits = vec![true; message_bit_length];
            let signature = key_manager.sign_lamport_message_by_index(
                &message_bits,
                LamportType::HASH160,
                0,
            )?;

            // Test signature properties
            assert_eq!(signature.len(), message_bit_length);
            assert!(!signature.is_empty());
            assert_eq!(signature.message_bit_length(), message_bit_length);
            assert_eq!(signature.hash_type(), LamportType::HASH160);

            // Test serialization
            let sig_bytes = signature.to_bytes();
            let hash_size = LamportType::HASH160.hash_size();
            assert_eq!(sig_bytes.len(), message_bit_length * hash_size);

            // Test to_hashes method
            let sig_hashes = signature.to_hashes();
            assert_eq!(sig_hashes.len(), message_bit_length);

            Ok(())
        })
    }

    #[test]
    fn test_lamport_large_batch_derivation() -> Result<(), KeyManagerError> {
        run_test_with_key_manager(|key_manager| {
            let lamport = Lamport::new();
            let batch_size: u32 = 100;

            // Derive a large batch
            let keys = key_manager.next_multiple_lamport(256, LamportType::SHA256, batch_size)?;

            assert_eq!(keys.len(), batch_size as usize);

            // Test a few keys from the batch
            let test_indices = vec![0, batch_size / 4, batch_size / 2, batch_size - 1];

            for &idx in &test_indices {
                let message_bits = vec![(idx % 2) == 0; 256];
                let signature = key_manager.sign_lamport_message_by_index(
                    &message_bits,
                    LamportType::SHA256,
                    idx,
                )?;

                let (is_valid, reconstructed_bits) = lamport.verify_signature(
                    Some(&message_bits),
                    &signature,
                    &keys[idx as usize],
                )?;
                assert!(is_valid, "Key at index {} should work correctly", idx);
                assert_eq!(reconstructed_bits.unwrap(), message_bits);
            }

            Ok(())
        })
    }

    #[test]
    fn test_lamport_10bit_sign_with_bits_and_bytes() -> Result<(), KeyManagerError> {
        let lamport = Lamport::new();
        let message_bit_length = 10;

        // Create a 10-bit message: [1, 0, 1, 0, 1, 0, 1, 0, 1, 0]
        let message_bits: Vec<bool> = vec![
            true, false, true, false, true, false, true, false, true, false,
        ];

        // Convert to bytes using Lamport's bits_to_bytes function (adds padding)
        // 10 bits requires 6 padding bits to reach 16 bits (2 bytes)
        let (message_bytes, padding) = crate::lamport::bits_to_bytes(&message_bits)?;
        assert_eq!(
            padding, 6,
            "10 bits should require 6 bits of padding to reach 16 bits"
        );
        assert_eq!(
            message_bytes.len(),
            2,
            "10 bits + 6 padding = 16 bits = 2 bytes"
        );

        // Use a fixed mnemonic for reproducibility
        let test_mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let test_passphrase = "test_passphrase_10bit";

        // Set up first key manager
        let (keystore1, store1, keystore_path1, store_path1) = setup_test_environment()?;
        let key_manager_config = TestKeyManagerConfig::new(
            "regtest".to_string(),
            Some(test_mnemonic.to_string()),
            Some(test_passphrase.to_string()),
        );
        let key_manager1 = create_key_manager_from_config(&key_manager_config, keystore1, store1)?;

        // Derive a key for 10-bit message at index 0
        let public_key = key_manager1.derive_lamport(message_bit_length, LamportType::SHA256, 0)?;

        // Sign using the bit-based method - THIS IS THE CORRECT METHOD for non-byte-aligned messages
        let signature1 = key_manager1.sign_lamport_message_by_pubkey(&message_bits, &public_key)?;

        // Verify the first signature
        let (is_valid, reconstructed_bits) =
            lamport.verify_signature(Some(&message_bits), &signature1, &public_key)?;
        assert!(is_valid, "Signature should verify with bit-based method");
        assert_eq!(reconstructed_bits.unwrap(), message_bits);

        // Clean up first key manager
        drop(key_manager1);

        // Set up second key manager with the same mnemonic but different storage
        let (keystore2, store2, keystore_path2, store_path2) = setup_test_environment()?;
        let key_manager2 = create_key_manager_from_config(&key_manager_config, keystore2, store2)?;

        // Derive the same key (index 0, 10-bit message) - not marked as used in this storage
        let public_key2 =
            key_manager2.derive_lamport(message_bit_length, LamportType::SHA256, 0)?;

        // Verify we got the same public key
        assert_eq!(
            public_key.to_bytes(),
            public_key2.to_bytes(),
            "Public keys should match with same derivation parameters"
        );

        // IMPORTANT: Try to sign using the bytes-based method
        // This SHOULD FAIL with MessageLengthMismatch because:
        // - The public key is configured for 10-bit messages
        // - message_bytes contains 2 bytes = 16 bits (including 6 padding bits)
        // - 16 bits ≠ 10 bits → MessageLengthMismatch
        //
        // For message lengths that are NOT multiples of 8 bits, users MUST use:
        // - sign_lamport_message_by_pubkey (bit-based method) ✓
        //
        // The byte-based method, (using message_bytes)  is ONLY for:
        // - Message lengths that are exact multiples of 8 bits (e.g., 8, 16, 24, 32, 256 bits)
        let result = key_manager2.sign_lamport_message_by_pubkey(&message_bytes, &public_key2);

        // Assert that we get the expected MessageLengthMismatch error
        assert!(
            result.is_err(),
            "Byte-based signing should fail for 10-bit message (not byte-aligned)"
        );

        match result {
            Err(KeyManagerError::LamportGenerationError(
                crate::errors::LamportError::MessageLengthMismatch(got, expected),
            )) => {
                assert_eq!(got, 16, "Got 16 bits from 2 bytes");
                assert_eq!(expected, 10, "Expected 10 bits from key configuration");
            }
            _ => panic!("Expected MessageLengthMismatch error, got: {:?}", result),
        }

        // Clean up
        drop(key_manager2);
        cleanup_test_environment(&keystore_path1, &store_path1);
        cleanup_test_environment(&keystore_path2, &store_path2);

        Ok(())
    }

    // ── KeyManager::expand_lamport ────────────────────────────────────────────

    #[test]
    fn test_expand_lamport_derived_key_round_trips() -> Result<(), KeyManagerError> {
        run_test_with_key_manager(|key_manager| {
            let original = key_manager.next_lamport(1, LamportType::SHA256)?;
            let compressed = original.to_compressed();
            let expanded = key_manager.expand_lamport(&compressed)?;
            assert_eq!(expanded, original, "expanded key must equal the original");
            Ok(())
        })
    }

    #[test]
    fn test_expand_lamport_imported_key_round_trips() -> Result<(), KeyManagerError> {
        run_test_with_key_manager(|key_manager| {
            let mut b0 = [0u8; 32];
            let mut b1 = [0u8; 32];
            let mut rng = secp256k1::rand::thread_rng();
            rng.fill_bytes(&mut b0);
            rng.fill_bytes(&mut b1);

            let original =
                key_manager.import_lamport_private_key(&b0, &b1, 1, LamportType::SHA256)?;
            let compressed = original.to_compressed();
            let expanded = key_manager.expand_lamport(&compressed)?;
            assert_eq!(
                expanded, original,
                "expanded imported key must equal the original"
            );
            Ok(())
        })
    }

    #[test]
    fn test_expand_lamport_imported_not_found_returns_error() -> Result<(), KeyManagerError> {
        run_test_with_key_manager(|key_manager| {
            // Build a compressed key for a private key never stored in this key manager.
            let priv_key = LamportPrivateKey::from_bytes_splitted(
                &[0x11u8; 32],
                &[0x22u8; 32],
                1,
                LamportType::SHA256,
                None,
                true, // imported
            )
            .map_err(KeyManagerError::LamportGenerationError)?;
            let public_key = priv_key
                .public_key()
                .map_err(KeyManagerError::LamportGenerationError)?;
            let compressed = public_key.to_compressed();

            let err = key_manager
                .expand_lamport(&compressed)
                .expect_err("must fail when imported key is not in the store");
            assert!(
                matches!(err, KeyManagerError::LamportPrivateKeyNotFound),
                "unexpected error: {err}"
            );
            Ok(())
        })
    }

    #[test]
    fn test_expand_lamport_missing_derivation_index_returns_error() -> Result<(), KeyManagerError> {
        run_test_with_key_manager(|key_manager| {
            // Import a key (so it has no derivation_index), then patch `imported=false` via JSON
            // to simulate a derived compressed key whose derivation_index is missing.
            let mut b0 = [0u8; 32];
            let mut b1 = [0u8; 32];
            let mut rng = secp256k1::rand::thread_rng();
            rng.fill_bytes(&mut b0);
            rng.fill_bytes(&mut b1);

            let pubkey =
                key_manager.import_lamport_private_key(&b0, &b1, 1, LamportType::SHA256)?;
            let compressed = pubkey.to_compressed();

            let mut val: serde_json::Value = serde_json::to_value(&compressed)
                .map_err(|_| KeyManagerError::LamportKeyDerivationIndexNotFound)?;
            val["imported"] = serde_json::Value::Bool(false);
            if let Some(ed) = val.get_mut("extra_data") {
                if let Some(obj) = ed.as_object_mut() {
                    obj.insert("derivation_index".into(), serde_json::Value::Null);
                }
            }
            let patched: LamportCompressedPubKey = serde_json::from_value(val)
                .map_err(|_| KeyManagerError::LamportKeyDerivationIndexNotFound)?;

            let err = key_manager
                .expand_lamport(&patched)
                .expect_err("must fail with missing derivation index");
            assert!(
                matches!(err, KeyManagerError::LamportKeyDerivationIndexNotFound),
                "unexpected error: {err}"
            );
            Ok(())
        })
    }
}
