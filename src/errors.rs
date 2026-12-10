use bitcoin::{hashes::FromSliceError, key::ParsePublicKeyError, secp256k1};
use thiserror::Error;

use config as settings;

use crate::{musig2::errors::Musig2SignerError, rsa::RSAError, winternitz::WinternitzType};

#[derive(Error, Debug)]
pub enum KeyManagerError {
    #[error("Failed from storage")]
    StorageError(#[from] storage_backend::error::StorageError),

    #[error("Invalid private key: {0}")]
    FailedToParsePublicKey(#[from] ParsePublicKeyError),

    #[error("Invalid private key: {0}")]
    FailedToParsePrivateKey(#[from] bitcoin::key::FromWifError),

    #[error("Failed to create DerivationPath, Xpriv or ChildNumber: {0}")]
    Bip32Error(#[from] bitcoin::bip32::Error),

    #[error("Failed to create new Winternitz key")]
    WinternitzGenerationError(#[from] WinternitzError),

    #[error("Failed to create new Lamport key")]
    LamportGenerationError(#[from] LamportError),

    #[error("Failed to tweak secret key")]
    FailedToTweakKey(#[from] secp256k1::Error),

    #[error("KeyPair not found for public key {0}")]
    KeyPairNotFound(String),

    #[error("Error in configuration")]
    ConfigError(#[from] ConfigError),

    #[error("Failed to sign message")]
    FailedToSignMessage,

    #[error("Invalid private key")]
    InvalidPrivateKey,

    #[error("Invalid lamport private key")]
    InvalidLamportPrivateKey,

    #[error("Invalid Mnemonic")]
    InvalidMnemonic,

    #[error("Mnemonic mismatch: {0}")]
    MnemonicMismatch(String),

    #[error("Mnemonic passphrase mismatch: {0}")]
    MnemonicPassphraseMismatch(String),

    #[error("Failed to open secure storage")]
    OpenError,

    #[error("Failed to read secure storage")]
    ReadError(storage_backend::error::StorageError),

    #[error("Failed to decode data")]
    FailedToDecodeData(#[from] FromSliceError),

    #[error("Failed to decode public key")]
    FailedToDecodePublicKey(#[from] bitcoin::key::FromSliceError),

    #[error("Failed to load Mnemonic from key store")]
    MnemonicNotFound,

    #[error("Failed to load Next keypair index from key store")]
    NextKeypairIndexNotFound,

    #[error("Failed to load Next Winternitz index from key store")]
    NextWinternitzIndexNotFound,

    #[error("Failed to load Next Lamport index from key store")]
    NextLamportIndexNotFound,

    #[error("Failed to load Mnemonic passphrase from key store")]
    MnemonicPassphraseNotFound,

    #[error("Failed to load Winternitz seed from key store")]
    WinternitzSeedNotFound,

    #[error("Failed to load Lamport seed from key store")]
    LamportSeedNotFound,

    #[error("Failed to load the BIP39 key derivation seed from key store")]
    KeyDerivationSeedNotFound,

    #[error("Corrupted BIP39 key derivation seed")]
    CorruptedKeyDerivationSeed,

    #[error("Corrupted Winternitz seed")]
    CorruptedWinternitzSeed,

    #[error("Corrupted Lamport seed")]
    CorruptedLamportSeed,

    #[error("Failed to convert data to byte array")]
    CorruptedData,

    #[error("Failed MuSig2 Operation: {0}")]
    Musig2SignerError(#[from] Musig2SignerError),

    #[error("Rsa Error: {0}")]
    RsaError(#[from] RSAError),

    #[error("Rsa key not found")]
    RsaKeyNotFound,

    #[error("Lamport key not found")]
    LamportKeyNotFound,

    #[error("Lamport key derivation index not found")]
    LamportKeyDerivationIndexNotFound,

    #[error("Lamport expansion fingerprint mismatch: the BLAKE3 id of the re-derived key does not match the compressed key. The seed may have changed, the keystore may have been swapped or removed, the metadata may be incorrect, or the compressed key may be corrupted.")]
    LamportExpansionFingerprintMismatch,

    #[error("Invalid RSA key size: {0}")]
    InvalidRSAKeySize(String),

    #[error("Cannot use ECDSA with Taproot (P2TR) keys. Use Schnorr signature instead")]
    EcdsaWithTaprootKey,

    #[error("Cannot use Schnorr signature with non-Taproot keys. Use ECDSA signature instead")]
    SchnorrWithNonTaprootKey,

    #[error("Failed to generate nonce seed using HKDF")]
    FailedToGenerateNonceSeed,

    #[error("Winternitz index {0} has already been used")]
    WinternitzIndexAlreadyUsed(u32),

    #[error("Winternitz index {0} has no signed value to purge")]
    WinternitzUsageNotFound(u32),

    #[error("Winternitz index {0} was not issued by this key manager")]
    WinternitzKeyNotIssued(u32),

    #[error(
        "Winternitz sign request for index {index} does not match the issued key: expected \
         {expected_type:?} over {expected_size} bytes, got {requested_type:?} over {requested_size} bytes"
    )]
    WinternitzSignRequestMismatch {
        index: u32,
        expected_type: WinternitzType,
        expected_size: usize,
        requested_type: WinternitzType,
        requested_size: usize,
    },

    #[error("Winternitz public key does not match the key issued at index {0}")]
    WinternitzPublicKeyMismatch(u32),

    #[error("Lamport index {0} has already been used")]
    LamportIndexAlreadyUsed(u32),

    #[error("Lamport index {0} has no signed value to purge")]
    LamportUsageNotFound(u32),

    #[error("Lamport imported key has already been used")]
    LamportImportedKeyAlreadyUsed,

    #[error("Lamport imported key has no signed value to purge")]
    LamportImportedUsageNotFound,

    #[error("Lamport key is not marked as imported")]
    LamportKeyNotMarkedAsImported,

    #[error("Lamport private key not found")]
    LamportPrivateKeyNotFound,

    #[error("Index overflow: cannot generate more keys")]
    IndexOverflow,
}

impl KeyManagerError {
    pub fn is_storage_error(&self) -> bool {
        matches!(
            self,
            KeyManagerError::StorageError(_) | KeyManagerError::ReadError(_)
        )
    }
}

#[derive(Error, Debug)]
pub enum CliError {
    #[error("Bad argument: {msg}")]
    BadArgument { msg: String },

    #[error("Unexpected error: {0}")]
    UnexpectedError(String),

    #[error("Invalid network: {0}")]
    InvalidNetwork(String),

    #[error("Invalid Winternitz Type: {0}")]
    InvalidWinternitzType(String),

    #[error("Invalid Configuration File: {0}")]
    InvalidConfigFile(String),

    #[error("Invalid Hex String: {0}")]
    InvalidHexString(String),

    #[error("Invalid RSA Key index: {0}")]
    InvalidRsaKey(usize),
}

#[derive(Error, Debug)]
pub enum ConfigError {
    #[error("while trying to build configuration")]
    ConfigFileError(#[from] settings::ConfigError),

    #[error("Winternitz seed is invalid")]
    InvalidWinternitzSeed,

    #[error("Key derivation seed is invalid")]
    InvalidKeyDerivationSeed,

    #[error("Mnemonic sentence is invalid")]
    InvalidMnemonicSentence,

    #[error("Network is invalid")]
    InvalidNetwork,
}

#[derive(Error, Debug)]
pub enum WinternitzError {
    #[error("Index overflow: cannot generate more keys")]
    IndexOverflow,

    #[error("Hash size of {0} bytes does not match the size specified in the Winternitz type {1}")]
    HashSizeMissmatch(usize, String),

    #[error("Signature size of {0} bytes must be a multiple of the size specified in the Winternitz type {1}")]
    InvalidSignatureLength(usize, String),

    #[error("Public key size of {0} bytes must be a multiple of the size specified in the Winternitz type {1}")]
    InvalidPublicKeyLength(usize, String),

    #[error("Invalid Winternitz type {0}")]
    InvalidWinternitzType(String),

    #[error("Extra data in Winternitz Public Key missing {0}")]
    ExtraDataMissing(String),

    #[error("Signature has {0} digits but the message alone needs {1}")]
    NotEnoughDigits(usize, usize),

    #[error("Message size of {0} digits is not a positive whole number of bytes")]
    InvalidMessageSize(usize),

    #[error("Message size of {0} digits does not match the expected {1} digits")]
    MessageSizeMismatch(usize, usize),

    #[error("Checksum size of {0} digits does not match the {1} digits the message size needs")]
    ChecksumSizeMismatch(usize, usize),

    #[error("Public key has {0} hashes but its message and checksum need {1}")]
    HashCountMismatch(usize, usize),

    #[error("Winternitz type {0} does not match the expected type {1}")]
    KeyTypeMismatch(String, String),
}

#[derive(Error, Debug)]
pub enum LamportError {
    #[error("Index overflow: cannot generate more keys")]
    IndexOverflow,

    #[error("Invalid Lamport type {0}")]
    InvalidLamportType(String),

    #[error("Hash size of {0} bytes does not match expected size {1}")]
    InvalidHashSize(usize, usize),

    #[error("Hash size of {0} bytes does not match expected size {1}")]
    HashSizeMismatch(usize, usize),

    #[error("Signature length {0} bytes does not match expected length {1} bytes")]
    InvalidSignatureLength(usize, usize),

    #[error("Public key length {0} bytes does not match expected length {1} bytes")]
    InvalidKeyLength(usize, usize),

    #[error("Extra data in Lamport Public Key missing {0}")]
    ExtraDataMissing(String),

    #[error("Index {0} out of bounds (length: {1})")]
    IndexOutOfBounds(usize, usize),

    #[error("Message length {0} bits does not match expected length {1} bits")]
    MessageLengthMismatch(usize, usize),

    #[error("Invalid bit value {0} (expected 0 or 1)")]
    InvalidBitValue(u8),

    #[error("Invalid bit length {0} (must be multiple of 8)")]
    InvalidBitLength(usize),

    #[error("Message bit length {0} exceeds maximum allowed length of {1} bits")]
    MessageBitLengthExceedsMax(usize, usize),

    #[error("Byte length {0} exceeds maximum allowed length of {1} bytes")]
    ByteLengthExceedsMax(usize, usize),

    #[error("Imported keys cannot have a derivation index (found: {0})")]
    ImportedKeyWithDerivationIndex(u32),

    #[error("Derived keys must have a derivation index")]
    DerivedKeyWithoutDerivationIndex,
}
