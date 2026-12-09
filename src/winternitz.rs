use core::fmt;
use std::{str::FromStr, vec};

use bitcoin::hashes::{ripemd160, sha256, Hash, HashEngine, Hmac, HmacEngine};
use serde::{Deserialize, Serialize};
use tracing::warn;

use crate::errors::WinternitzError;

pub const NBITS: usize = 4; // Nibbles
pub const W: usize = 2usize.pow(NBITS as u32) - 1; // Winternitz parameter (times to hash)
pub const SHA256_SIZE: usize = 32;
pub const RIPEMD160_SIZE: usize = 20;

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum WinternitzType {
    SHA256,
    HASH160,
}

impl WinternitzType {
    /// Byte that identifies the hash type in key derivation.
    pub fn type_tag(&self) -> u8 {
        match self {
            WinternitzType::SHA256 => 0,
            WinternitzType::HASH160 => 1,
        }
    }
}

pub trait HashFunction {
    fn hash(&self, data: &WinternitzHash) -> WinternitzHash;
    fn hash_size(&self) -> usize;
}

impl HashFunction for WinternitzType {
    fn hash(&self, data: &WinternitzHash) -> WinternitzHash {
        let hash = match self {
            WinternitzType::SHA256 => WinternitzHash::new(
                sha256::Hash::hash(&data.to_bytes())
                    .as_byte_array()
                    .to_vec(),
            ),
            WinternitzType::HASH160 => {
                let sha256 = sha256::Hash::hash(&data.to_bytes());
                let hash160 = ripemd160::Hash::hash(sha256.as_byte_array());
                WinternitzHash::new(hash160.as_byte_array().to_vec())
            }
        };

        hash
    }

    fn hash_size(&self) -> usize {
        match self {
            WinternitzType::SHA256 => SHA256_SIZE,
            WinternitzType::HASH160 => RIPEMD160_SIZE,
        }
    }
}

impl fmt::Display for WinternitzType {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}

impl FromStr for WinternitzType {
    type Err = WinternitzError;

    fn from_str(input: &str) -> Result<WinternitzType, Self::Err> {
        match input.to_uppercase().as_str() {
            "SHA256" => Ok(WinternitzType::SHA256),
            "HASH160" => Ok(WinternitzType::HASH160),
            _ => Err(WinternitzError::InvalidWinternitzType(input.to_string())),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WinternitzHash {
    hash: Vec<u8>,
}

impl WinternitzHash {
    fn new(hash: Vec<u8>) -> Self {
        WinternitzHash { hash }
    }

    pub fn len(&self) -> usize {
        self.hash.len()
    }

    pub fn is_empty(&self) -> bool {
        self.hash.is_empty()
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        self.hash.clone()
    }

    pub fn to_hex(&self) -> String {
        hex::encode(&self.hash)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WinternitzSignature {
    hashes: Vec<WinternitzHash>,
    digits: Vec<u8>,
    message_length: usize,
}

impl WinternitzSignature {
    pub fn new(message_length: usize) -> Self {
        WinternitzSignature {
            hashes: vec![],
            digits: vec![],
            message_length,
        }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::new();

        for hash in self.hashes.iter() {
            bytes.extend_from_slice(&hash.hash);
        }

        bytes
    }

    pub fn from_bytes(
        bytes: &[u8],
        message_digits: usize,
        hash_type: WinternitzType,
    ) -> Result<Self, WinternitzError> {
        let hash_size = hash_type.hash_size();

        if !bytes.len().is_multiple_of(hash_size) {
            return Err(WinternitzError::InvalidSignatureLength(
                bytes.len(),
                hash_type.to_string(),
            ));
        }

        let mut signature = WinternitzSignature::new(message_digits);

        for i in 0..bytes.len() / hash_size {
            let start = i * hash_size;
            let end = start + hash_size;
            let hash = WinternitzHash::new(bytes[start..end].to_vec());
            signature.push_hash(hash);
        }

        Ok(signature)
    }

    pub fn from_hashes_and_digits(
        hashes: &[u8],
        checksummed_digits: &[u8],
        message_length: usize,
        hash_type: WinternitzType,
    ) -> Result<Self, WinternitzError> {
        let hash_size = hash_type.hash_size();

        if !hashes.len().is_multiple_of(hash_size) {
            return Err(WinternitzError::InvalidSignatureLength(
                hashes.len(),
                hash_type.to_string(),
            ));
        }

        if checksummed_digits.len() < message_length {
            return Err(WinternitzError::NotEnoughDigits(
                checksummed_digits.len(),
                message_length,
            ));
        }

        let mut signature = WinternitzSignature::new(message_length);

        for i in 0..hashes.len() / hash_size {
            let start = i * hash_size;
            let end = start + hash_size;
            let hash = WinternitzHash::new(hashes[start..end].to_vec());
            signature.push_hash(hash);
        }

        for digit in checksummed_digits.iter() {
            // Read digits above W as W, like the on-chain check (OP_MIN)
            signature.push_digit((*digit).min(W as u8));
        }

        Ok(signature)
    }

    pub fn to_hashes(&self) -> Vec<Vec<u8>> {
        let mut hashes = vec![];

        for hash in self.hashes.iter() {
            hashes.push(hash.to_bytes());
        }

        hashes
    }

    pub fn len(&self) -> usize {
        self.hashes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.hashes.is_empty()
    }

    pub fn checksummed_message_digits(&self) -> Vec<u8> {
        self.digits.clone()
    }

    pub fn message_length(&self) -> usize {
        self.message_length
    }

    /// Returns the number of checksum digits, or 0 if the signature has no digits
    /// (e.g. when built with [`WinternitzSignature::from_bytes`]).
    pub fn checksum_length(&self) -> usize {
        self.digits.len().saturating_sub(self.message_length)
    }

    /// Returns the message digits, or an empty vector if the signature has no digits
    /// (e.g. when built with [`WinternitzSignature::from_bytes`]).
    pub fn message_digits(&self) -> Vec<u8> {
        let mut copy = self.digits.clone();
        copy.reverse();
        copy[self.checksum_length()..].to_vec()
    }

    /// Returns the message bytes, or an empty vector if the signature has no digits
    /// (see [`WinternitzSignature::message_digits`]).
    pub fn message_bytes(&self) -> Vec<u8> {
        from_message_digits(&self.message_digits())
    }

    fn push_hash(&mut self, hash: WinternitzHash) {
        self.hashes.push(hash);
    }

    fn hash_at(&self, index: usize) -> WinternitzHash {
        self.hashes[index].clone()
    }

    fn push_digit(&mut self, digit: u8) {
        self.digits.push(digit);
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtraData {
    message_size: usize,
    checksum_size: usize,
    derivation_index: u32,
}

impl ExtraData {
    fn new(message_size: usize, checksum_size: usize, derivation_index: u32) -> Self {
        ExtraData {
            message_size,
            checksum_size,
            derivation_index,
        }
    }

    pub fn message_size(&self) -> usize {
        self.message_size
    }

    pub fn checksum_size(&self) -> usize {
        self.checksum_size
    }

    pub fn derivation_index(&self) -> u32 {
        self.derivation_index
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WinternitzPublicKey {
    hashes: Vec<WinternitzHash>,
    hash_type: WinternitzType,
    extra_data: Option<ExtraData>,
}

impl WinternitzPublicKey {
    pub fn from(private_key: WinternitzPrivateKey) -> Result<Self, WinternitzError> {
        private_key.public_key()
    }

    fn new(hash_type: WinternitzType, extra_data: Option<ExtraData>) -> Self {
        WinternitzPublicKey {
            hashes: Vec::new(),
            hash_type,
            extra_data,
        }
    }

    fn push_hash(&mut self, hash: WinternitzHash) -> Result<(), WinternitzError> {
        if hash.len() != self.hash_type.hash_size() {
            return Err(WinternitzError::HashSizeMissmatch(
                hash.len(),
                self.hash_type.to_string(),
            ));
        }

        self.hashes.push(hash);

        Ok(())
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::new();

        for hash in self.hashes.iter() {
            bytes.extend_from_slice(&hash.hash);
        }

        bytes
    }

    pub fn from_bytes(bytes: &[u8], hash_type: WinternitzType) -> Result<Self, WinternitzError> {
        let hash_size = hash_type.hash_size();

        if !bytes.len().is_multiple_of(hash_size) {
            return Err(WinternitzError::InvalidPublicKeyLength(
                bytes.len(),
                hash_type.to_string(),
            ));
        }

        let mut public_key = WinternitzPublicKey::new(hash_type, None);

        for i in 0..bytes.len() / hash_size {
            let start = i * hash_size;
            let end = start + hash_size;
            let hash = WinternitzHash::new(bytes[start..end].to_vec());
            public_key.push_hash(hash)?;
        }

        Ok(public_key)
    }

    pub fn to_hashes(&self) -> Vec<Vec<u8>> {
        let mut hashes = vec![];

        for hash in self.hashes.iter() {
            hashes.push(hash.to_bytes());
        }

        hashes
    }

    pub fn to_hashes_string(&self) -> Vec<String> {
        self.hashes
            .iter()
            .map(|hash| hex::encode(&hash.hash))
            .collect()
    }

    pub fn total_len(&self) -> usize {
        self.hashes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.hashes.is_empty()
    }

    pub fn hash_size(&self) -> usize {
        self.hash_type.hash_size()
    }

    pub fn key_type(&self) -> WinternitzType {
        self.hash_type
    }

    pub fn extra_data(&self) -> Option<ExtraData> {
        self.extra_data.clone()
    }

    pub fn message_size(&self) -> Result<usize, WinternitzError> {
        let message_size = self
            .extra_data
            .as_ref()
            .ok_or(WinternitzError::ExtraDataMissing(
                "message_size".to_string(),
            ))?
            .message_size;

        Ok(message_size)
    }

    pub fn checksum_size(&self) -> Result<usize, WinternitzError> {
        let checksum_size = self
            .extra_data
            .as_ref()
            .ok_or(WinternitzError::ExtraDataMissing(
                "checksum_size".to_string(),
            ))?
            .checksum_size;

        Ok(checksum_size)
    }

    pub fn derivation_index(&self) -> Result<u32, WinternitzError> {
        let derivation_index = self
            .extra_data
            .as_ref()
            .ok_or(WinternitzError::ExtraDataMissing(
                "derivation_index".to_string(),
            ))?
            .derivation_index;

        Ok(derivation_index)
    }

    pub fn base(&self) -> usize {
        W
    }

    pub fn bits_per_digit(&self) -> u32 {
        NBITS as u32
    }

    /// Checks that the key's hashes match the message size it declares.
    pub fn validate(&self) -> Result<(), WinternitzError> {
        let message_size = self.message_size()?;
        // A positive whole number of bytes, small enough for its checksum to be computed
        if message_size == 0
            || !message_size.is_multiple_of(8 / NBITS)
            || message_size.checked_mul(W).is_none()
        {
            return Err(WinternitzError::InvalidMessageSize(message_size));
        }

        let expected_checksum_size = checksum_length(message_size);
        let checksum_size = self.checksum_size()?;
        if checksum_size != expected_checksum_size {
            return Err(WinternitzError::ChecksumSizeMismatch(
                checksum_size,
                expected_checksum_size,
            ));
        }

        let expected_hashes = message_size + expected_checksum_size;
        if self.hashes.len() != expected_hashes {
            return Err(WinternitzError::HashCountMismatch(
                self.hashes.len(),
                expected_hashes,
            ));
        }

        let hash_size = self.hash_type.hash_size();
        if let Some(hash) = self.hashes.iter().find(|hash| hash.len() != hash_size) {
            return Err(WinternitzError::HashSizeMissmatch(
                hash.len(),
                self.hash_type.to_string(),
            ));
        }

        Ok(())
    }

    /// Like [`WinternitzPublicKey::validate`], and checks the message size and hash type too.
    pub fn validate_for(
        &self,
        message_size_in_bytes: usize,
        key_type: WinternitzType,
    ) -> Result<(), WinternitzError> {
        if self.hash_type != key_type {
            return Err(WinternitzError::KeyTypeMismatch(
                self.hash_type.to_string(),
                key_type.to_string(),
            ));
        }

        let expected_message_size = message_digits_length(message_size_in_bytes);
        let message_size = self.message_size()?;
        if message_size != expected_message_size {
            return Err(WinternitzError::MessageSizeMismatch(
                message_size,
                expected_message_size,
            ));
        }

        self.validate()
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct WinternitzPrivateKey {
    hashes: Vec<WinternitzHash>,
    hash_type: WinternitzType,
    message_size: usize,
    checksum_size: usize,
    derivation_index: u32,
}

impl WinternitzPrivateKey {
    pub fn new(
        hash_type: WinternitzType,
        derivation_index: u32,
        message_size: usize,
        checksum_size: usize,
    ) -> Self {
        WinternitzPrivateKey {
            hashes: Vec::new(),
            hash_type,
            message_size,
            checksum_size,
            derivation_index,
        }
    }

    pub fn public_key(&self) -> Result<WinternitzPublicKey, WinternitzError> {
        let mut public_key = WinternitzPublicKey::new(
            self.hash_type,
            Some(ExtraData::new(
                self.message_size,
                self.checksum_size,
                self.derivation_index,
            )),
        );

        for h in self.hashes.iter() {
            let mut hashed_pk = h.clone(); // Start with sks as hashed_pk

            for _ in 0..W {
                hashed_pk = self.hash_type.hash(&hashed_pk);
            }

            public_key.push_hash(hashed_pk)?;
        }

        Ok(public_key)
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        for hash in self.hashes.iter() {
            bytes.extend_from_slice(&hash.hash);
        }
        bytes
    }

    pub fn to_hashes(&self) -> Vec<Vec<u8>> {
        let mut hashes = vec![];

        for hash in self.hashes.iter() {
            hashes.push(hash.to_bytes());
        }

        hashes
    }

    pub fn len(&self) -> usize {
        self.hashes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.hashes.is_empty()
    }

    pub fn hash_size(&self) -> usize {
        self.hash_type.hash_size()
    }

    pub fn key_type(&self) -> WinternitzType {
        self.hash_type
    }

    pub fn derivation_index(&self) -> u32 {
        self.derivation_index
    }

    fn push_hash(&mut self, hash: WinternitzHash) -> Result<(), WinternitzError> {
        if hash.len() != self.hash_type.hash_size() {
            return Err(WinternitzError::HashSizeMissmatch(
                hash.len(),
                self.hash_type.to_string(),
            ));
        }

        self.hashes.push(hash);

        Ok(())
    }

    fn hash_at(&self, index: usize) -> WinternitzHash {
        self.hashes[index].clone()
    }
}

#[derive(Default)]
pub struct Winternitz {}

impl Winternitz {
    pub fn new() -> Self {
        Winternitz {}
    }

    pub fn generate_public_key(
        &self,
        master_secret: &[u8],
        key_type: WinternitzType,
        message_size: usize,
        checksum_size: usize,
        derivation_index: u32,
    ) -> Result<WinternitzPublicKey, WinternitzError> {
        let private_key = self.generate_private_key(
            master_secret,
            key_type,
            message_size,
            checksum_size,
            derivation_index,
        )?;
        // Dev note: we do not store private winternitz keys because of storage scalability reasons
        let public_key = WinternitzPublicKey::from(private_key)?;

        Ok(public_key)
    }

    pub fn generate_private_key(
        &self,
        master_secret: &[u8],
        key_type: WinternitzType,
        message_size: usize,
        checksum_size: usize,
        derivation_index: u32,
    ) -> Result<WinternitzPrivateKey, WinternitzError> {
        let private_key = self.generate_hashes(
            master_secret,
            key_type,
            message_size,
            checksum_size,
            derivation_index,
        )?;

        Ok(private_key)
    }

    /// Signs `checksummed_message` using one `private_key` hash per message digit.
    ///
    /// # Panics
    ///
    /// Panics if `private_key` has fewer hashes than `checksummed_message` has digits.
    /// Callers of this function are responsible for passing a key generated for this
    /// message size; calling it directly with a key for a shorter message will panic.
    /// Signing through [`KeyManager`](crate::key_manager::KeyManager) cannot trigger it,
    /// because it always generates the key from the message it signs.
    pub fn sign_message(
        &self,
        message_digits: usize,
        checksummed_message: &[u8],
        private_key: &WinternitzPrivateKey,
    ) -> WinternitzSignature {
        let mut signature = WinternitzSignature::new(message_digits);
        let key_type = private_key.key_type();

        for (i, digit) in checksummed_message.iter().enumerate() {
            let mut hashed_val = private_key.hash_at(i);
            for _ in 0..(*digit as usize) {
                hashed_val = key_type.hash(&hashed_val);
            }

            signature.push_hash(hashed_val);
            signature.push_digit(*digit);
        }

        signature
    }

    pub fn verify_signature(
        &self,
        checksummed_message: &[u8],
        signature: &WinternitzSignature,
        public_key: &WinternitzPublicKey,
    ) -> Result<bool, WinternitzError> {
        // A signature needs one hash per checksummed message digit
        if signature.len() < checksummed_message.len() {
            return Ok(false);
        }

        let mut generated_public_key: WinternitzPublicKey =
            WinternitzPublicKey::new(public_key.key_type(), public_key.extra_data());

        let key_type = public_key.key_type();

        for (i, mut digit) in checksummed_message.iter().enumerate() {
            let mut hashed_val = signature.hash_at(i);

            if *digit > W as u8 {
                warn!("Invalid digit: {} capping to {}", digit, W as u8);
                digit = &(W as u8);
            }

            for _ in 0..(W - *digit as usize) {
                hashed_val = key_type.hash(&hashed_val);
            }

            generated_public_key.push_hash(hashed_val)?;
        }

        Ok(generated_public_key == *public_key)
    }

    fn generate_hashes(
        &self,
        master_secret: &[u8],
        key_type: WinternitzType,
        message_size: usize,
        checksum_size: usize,
        derivation_index: u32,
    ) -> Result<WinternitzPrivateKey, WinternitzError> {
        validate_following_derivation_index(derivation_index)?;

        let mut private_key =
            WinternitzPrivateKey::new(key_type, derivation_index, message_size, checksum_size);

        for i in 0..message_size + checksum_size {
            let privk = self.generate_hash(
                master_secret,
                key_type,
                message_size,
                derivation_index,
                i as u32,
            );
            private_key.push_hash(privk)?;
        }

        Ok(private_key)
    }

    /// Chain secret at `internal_index` of the key at `index`.
    ///
    /// The hash type and the message size are part of the input, so keys of different shapes at
    /// the same index share no secrets: signing at an index with another type or size cannot
    /// reveal the chains of the key issued there.
    fn generate_hash(
        &self,
        master_secret: &[u8],
        key_type: WinternitzType,
        message_size: usize,
        index: u32,
        internal_index: u32,
    ) -> WinternitzHash {
        let mut engine = HmacEngine::<sha256::Hash>::new(master_secret);
        engine.input(&index.to_le_bytes());
        engine.input(&internal_index.to_le_bytes());
        engine.input(&[key_type.type_tag()]);
        engine.input(&(message_size as u64).to_le_bytes());

        let hash = Hmac::<sha256::Hash>::from_engine(engine);
        WinternitzHash::new(hash[..key_type.hash_size()].to_vec())
    }
}

pub fn to_checksummed_message(message_bytes: &[u8]) -> Vec<u8> {
    let mut message_digits = to_message_digits(message_bytes);
    let mut checksummed = calculate_checksum(&message_digits);

    checksummed.append(&mut message_digits);
    checksummed.reverse();
    checksummed
}

pub fn calculate_checksum(message_digits: &[u8]) -> Vec<u8> {
    // Calculate the sum of all message digits
    let mut sum: u32 = 0;
    for digit in message_digits {
        sum += *digit as u32;
    }

    // Calculate the checksum using Winternitz formula:
    // checksum = (W * number_of_digits) - sum_of_digits
    // To calculate the checksum is the inverse of the sum of the message digits, it's the same as summing (W-digit[i]) for all digits
    let checksum = (W * message_digits.len() - sum as usize) as u32;
    let checksum_size = checksum_length(message_digits.len());
    to_digits(checksum, checksum_size)
}

pub fn checksum_length(message_digits_len: usize) -> usize {
    let log_digits_per_message: f32 =
        ((W * message_digits_len) as f32).log((W + 1) as f32).ceil() + 1.0;
    // `as` from float to integer saturates (NaN -> 0, -inf -> 0), so this cannot panic;
    // the value is at most ~17 for usize::MAX digits.
    log_digits_per_message as usize
}

pub fn message_digits_length(message_size_in_bytes: usize) -> usize {
    message_size_in_bytes * 8 / NBITS
}

pub fn message_bytes_length(message_digits_len: usize) -> usize {
    message_digits_len * NBITS / 8
}

fn split_byte(byte: u8) -> (u8, u8) {
    let high_nibble: u8 = (byte & 0xF0) >> 4;
    let low_nibble: u8 = byte & 0x0F;
    (high_nibble, low_nibble)
}

fn to_message_digits(message_bytes: &[u8]) -> Vec<u8> {
    let mut message_digits = Vec::new();

    for byte in message_bytes.iter() {
        let (high_nibble, low_nibble) = split_byte(*byte);
        message_digits.push(high_nibble);
        message_digits.push(low_nibble);
    }

    message_digits
}

fn from_message_digits(message_digits: &[u8]) -> Vec<u8> {
    let mut message_bytes = Vec::new();

    for chunk in message_digits.chunks(2) {
        if let [high_nibble, low_nibble] = *chunk {
            // Combine the high and low nibbles into a single byte
            let byte = (high_nibble << 4) | low_nibble;
            message_bytes.push(byte);
        }
    }

    message_bytes
}

// Converts a number to an array of digits of size number_of_digits.
// If the number is smaller than the number of digits, the remaining digits are filled with 0.
fn to_digits(mut number: u32, number_of_digits: usize) -> Vec<u8> {
    let mut digits = Vec::with_capacity(number_of_digits);

    for _ in 0..number_of_digits {
        let digit = number % (W + 1) as u32;
        number /= (W + 1) as u32;
        digits.push(digit as u8);
    }

    digits.resize(number_of_digits, 0);
    digits
}

// ========== Validation Helper Functions ==========

/// Validates that we are 1 index below the overflow threshold for u32
fn validate_following_derivation_index(derivation_index: u32) -> Result<(), WinternitzError> {
    derivation_index
        .checked_add(1)
        .ok_or(WinternitzError::IndexOverflow)?;

    Ok(())
}
