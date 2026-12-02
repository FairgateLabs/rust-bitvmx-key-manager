use bitcoin::{
    secp256k1::{schnorr::Signature, SecretKey},
    Network, PrivateKey, PublicKey,
};
use musig2::{
    aggregate_partial_signatures, secp::Scalar, verify_partial, verify_single, AggNonce,
    CompactSignature, PartialSignature, SecNonce,
};
use std::{collections::HashMap, rc::Rc, str::FromStr};
use storage_backend::{
    error::StorageError,
    key::StorageKey,
    storage::Storage,
};
use tracing::{debug, error};
use uuid::Uuid;
use zeroize::Zeroizing;

use musig2::{KeyAggContext, PubNonce};

use super::{
    errors::Musig2SignerError,
    helper::{to_bitcoin_pubkey, to_musig_pubkey},
    types::{MessageId, Musig2MessageData, Musig2SessionData, SeededNonceRequest},
};

/// Keys used for storing data in the key-value store
enum StoreKey {
    /// Stores the nonce index for a given public key
    IndexForNonceGeneration(PublicKey),
    MuSig2ParticipantPubKeys {
        aggregated_pubkey: String,
    },
    MuSig2MyPublicKey {
        aggregated_pubkey: String,
    },
    MuSig2MessageIds {
        aggregated_pubkey: String,
        session_id: String,
    },
    MuSig2PubNonces {
        aggregated_pubkey: String,
        session_id: String,
        message_id: String,
    },
    MuSig2PubNonce {
        aggregated_pubkey: String,
        session_id: String,
        message_id: String,
        participant_pubkey: String,
    },
    MuSig2SecretNonce {
        aggregated_pubkey: String,
        session_id: String,
        message_id: String,
    },
    MuSig2Tweak {
        aggregated_pubkey: String,
        session_id: String,
        message_id: String,
    },
    MuSig2Message {
        aggregated_pubkey: String,
        session_id: String,
        message_id: String,
    },
    MuSig2PartialSignatures {
        aggregated_pubkey: String,
        session_id: String,
        message_id: String,
    },
    MuSig2PartialSignature {
        aggregated_pubkey: String,
        session_id: String,
        message_id: String,
        participant_pubkey: String,
    },
}

/// MuSig2Signer manages the multi-signature signing process.
///
/// The signing process follows these steps:
///
/// 1. Initialize a new signing session with `init_musig2()`
/// 2. Generate public nonces for each message using `generate_pub_nonce()`
/// 3. Get your public nonces with `get_my_pub_nonces()` to share with other participants
/// 4. Aggregate all participants' nonces with `aggregate_nonces()`
/// 5. Get your partial signatures with `get_my_partial_signatures()`
/// 6. Aggregate all partial signatures with `aggregate_partial_signatures()`
/// 7. Get final signature for a message with `get_aggregate_partial_signature()`
pub struct MuSig2Signer {
    store: Rc<Storage>,
}

pub type PartialSignatureData = HashMap<
    String,
    (
        Vec<u8>,
        SecNonce,
        Option<musig2::secp256k1::Scalar>,
        AggNonce,
    ),
>;

#[allow(dead_code)]
pub trait MuSig2SignerApi {
    /// Initializes a new MuSig2 signing session.
    ///
    /// # Arguments
    ///
    /// * `participant_pubkeys` - Public keys of all signing participants (will be sorted internally)
    /// * `my_pub_key` - Public key of the current participant
    ///
    /// # Returns
    ///
    /// Returns Ok(()) if initialization succeeds, or an error if:
    /// - Less than 2 participants
    /// - Current participant's key not included
    fn new_session(
        &self,
        participant_pubkeys: Vec<PublicKey>,
        my_pub_key: PublicKey,
    ) -> Result<PublicKey, Musig2SignerError>;

    /// Aggregates public nonces from other participants.
    ///
    /// # Arguments
    ///
    /// * `id` - Session identifier
    /// * `pub_nonces_map` - Map of participant public keys to their public nonces with message IDs
    ///
    /// # Returns
    ///
    /// Ok if nonces are successfully aggregated, error if:
    /// - Session not found
    /// - Invalid public key
    /// - Nonce already exists
    fn aggregate_nonces(
        &self,
        aggregated_pubkey: &PublicKey,
        id: &str,
        pub_nonces_map: HashMap<PublicKey, Vec<(MessageId, PubNonce)>>,
    ) -> Result<(), Musig2SignerError>;

    /// Gets this participant's public nonces for all messages.
    ///
    /// # Arguments
    ///
    /// * `id` - Session identifier
    ///
    /// # Returns
    ///
    /// Vector of message IDs and public nonces, or error if:
    /// - Session not found
    /// - Nonces not yet generated
    fn get_my_pub_nonces(
        &self,
        aggregated_pubkey: &PublicKey,
        id: &str,
    ) -> Result<Vec<(MessageId, PubNonce)>, Musig2SignerError>;

    fn get_my_pub_nonce(
        &self,
        aggregated_pubkey: &PublicKey,
        id: &str,
        message_id: &str,
    ) -> Result<PubNonce, Musig2SignerError>;

    /// Aggregates partial signatures from other participants.
    ///
    /// # Arguments
    ///
    /// * `id` - Session identifier
    /// * `partial_signatures` - Map of participant public keys to their partial signatures with message IDs
    ///
    /// # Returns
    ///
    /// Ok if signatures are successfully aggregated, error if:
    /// - Session not found
    /// - Invalid public key
    /// - Invalid partial signature
    /// - Signature already exists
    fn save_partial_signatures(
        &self,
        aggregated_pubkey: &PublicKey,
        id: &str,
        partial_signatures: HashMap<PublicKey, Vec<(MessageId, PartialSignature)>>,
    ) -> Result<(), Musig2SignerError>;

    /// Gets this participant's partial signatures for all messages.
    ///
    /// # Arguments
    ///
    /// * `id` - Session identifier
    ///
    /// # Returns
    ///
    /// Vector of message IDs and partial signatures, or error if:
    /// - Session not found
    /// - Incomplete participant nonces
    fn get_data_for_partial_signatures(
        &self,
        aggregated_pubkey: &PublicKey,
        id: &str,
    ) -> Result<PartialSignatureData, Musig2SignerError>;

    fn get_data_for_partial_signature(
        &self,
        aggregated_pubkey: &PublicKey,
        id: &str,
        message_id: &str,
    ) -> Result<
        (
            Vec<u8>,
            SecNonce,
            Option<musig2::secp256k1::Scalar>,
            AggNonce,
        ),
        Musig2SignerError,
    >;

    /// Verifies partial signatures from a participant.
    ///
    /// # Arguments
    ///
    /// * `id` - Session identifier
    /// * `pubkey` - Public key of participant whose signatures to verify
    /// * `partial_signatures` - Vector of message IDs and partial signatures to verify
    ///
    /// # Returns
    ///
    /// True if all signatures are valid, error if:
    /// - Session not found
    /// - Invalid partial signature
    fn verify_partial_signatures(
        &self,
        aggregated_pubkey: &PublicKey,
        id: &str,
        pubkey: PublicKey,
        partial_signatures: Vec<(MessageId, PartialSignature)>,
    ) -> Result<bool, Musig2SignerError>;

    /// Verifies a final signature for a specific message.
    ///
    /// # Arguments
    ///
    /// * `id` - Session identifier
    /// * `message_id` - ID of message to verify signature for
    /// * `final_signature` - Final aggregated signature to verify
    /// * `aggregated_pubkey` - Aggregated public key from init_musig2
    ///
    /// # Returns
    ///
    /// True if signature is valid, error if:
    /// - Session not found
    /// - Invalid signature
    fn verify_final_signature(
        &self,
        message_id: &str,
        final_signature: Signature,
        aggregated_pubkey: PublicKey,
        id: &str,
    ) -> Result<bool, Musig2SignerError>;

    /*
    /// Computes the aggregated public key from participant public keys.
    ///
    /// # Arguments
    ///
    /// * `participant_pubkeys` - Vector of participant public keys to aggregate
    ///
    /// # Returns
    ///
    /// Aggregated public key, or error if:
    /// - Invalid public key format
    /// - Error during key aggregation
    /fn get_aggregated_pubkey(&self, session_id: &str) -> Result<PublicKey, Musig2SignerError>;*/

    /// Gets the final aggregated signature for a specific message.
    ///
    /// # Arguments
    ///
    /// * `musig_id` - Session identifier
    /// * `message_id` - ID of message to get signature for
    ///
    /// # Returns
    ///
    /// Final aggregated signature, or error if:
    /// - Session not found
    /// - Message not found
    /// - Missing partial signatures
    fn get_aggregated_signature(
        &self,
        aggregated_pubkey: &PublicKey,
        id: &str,
        message_id: &str,
    ) -> Result<Signature, Musig2SignerError>;
}

impl MuSig2SignerApi for MuSig2Signer {
    fn new_session(
        &self,
        participant_pubkeys: Vec<PublicKey>,
        my_pub_key: PublicKey,
    ) -> Result<PublicKey, Musig2SignerError> {
        if participant_pubkeys.len() < 2 {
            return Err(Musig2SignerError::InvalidNumberOfParticipants);
        }

        let participant_index: Option<usize> = participant_pubkeys
            .iter()
            .position(|&pubkey| pubkey == my_pub_key);

        if participant_index.is_none() {
            return Err(Musig2SignerError::InvalidNumberOfParticipants);
        }

        // Sort participants by public key
        let mut sorted_participants = participant_pubkeys.clone();
        sorted_participants.sort();

        let key_agg_context = self.get_key_agg_context_aux(sorted_participants.clone(), None)?;
        let aggregated_pubkey: musig2::secp256k1::PublicKey = key_agg_context.aggregated_pubkey();
        let aggregated_pubkey = to_bitcoin_pubkey(aggregated_pubkey)?;
        debug!(
            "Creating sessing for aggregated pubkey: {}",
            aggregated_pubkey.to_string()
        );

        let session_data = (aggregated_pubkey, sorted_participants, my_pub_key);

        self.save_musig_session_data(session_data)?;
        Ok(aggregated_pubkey)
    }

    fn get_my_pub_nonce(
        &self,
        aggregated_pubkey: &PublicKey,
        id: &str,
        message_id: &str,
    ) -> Result<PubNonce, Musig2SignerError> {
        let my_pub_key = self.my_public_key(aggregated_pubkey)?;
        match self.get_pub_nonce(aggregated_pubkey, id, message_id, &my_pub_key)? {
            Some(pub_nonce) => Ok(pub_nonce),
            None => Err(Musig2SignerError::NoncesNotGenerated),
        }
    }

    fn get_my_pub_nonces(
        &self,
        aggregated_pubkey: &PublicKey,
        id: &str,
    ) -> Result<Vec<(MessageId, PubNonce)>, Musig2SignerError> {
        let my_pub_key = self.my_public_key(aggregated_pubkey)?;
        let message_ids = self.get_message_ids(aggregated_pubkey, id);

        let message_ids = match message_ids {
            Ok(ids) => ids,
            Err(_) => {
                error!(
                    "Failed to get message IDs for aggregated pubkey: {}",
                    aggregated_pubkey.to_string()
                );
                return Err(Musig2SignerError::NoncesNotGenerated);
            }
        };

        let mut pub_nonces = Vec::new();

        for message_id in message_ids.iter() {
            let pub_nonce =
                match self.get_pub_nonce(aggregated_pubkey, id, message_id, &my_pub_key)? {
                    Some(pub_nonce) => pub_nonce,
                    None => return Err(Musig2SignerError::NoncesNotGenerated),
                };
            pub_nonces.push((message_id.clone(), pub_nonce));
        }

        Ok(pub_nonces)
    }

    fn aggregate_nonces(
        &self,
        aggregated_pubkey: &PublicKey,
        id: &str,
        pub_nonces_map: HashMap<PublicKey, Vec<(MessageId, PubNonce)>>,
    ) -> Result<(), Musig2SignerError> {
        debug!(
            "Aggregating nonces for aggregated pubkey: {}
                with nonces: {:?}",
            aggregated_pubkey.to_string(),
            pub_nonces_map
        );

        let participant_pubkeys = self.get_participant_pub_keys(aggregated_pubkey)?;

        let my_pub_key = self.my_public_key(aggregated_pubkey)?;

        if pub_nonces_map.len() != (participant_pubkeys.len() - 1) {
            return Err(Musig2SignerError::InvalidParticipantNonces);
        }

        for pub_key in pub_nonces_map.keys() {
            if *pub_key == my_pub_key {
                return Err(Musig2SignerError::InvalidPublicKey);
            }
        }

        // Validate that all nonces are valid
        for (pub_key, nonces) in &pub_nonces_map {
            for (message_id_nonce, nonce) in nonces {
                let key = self.get_key(StoreKey::MuSig2PubNonce {
                    aggregated_pubkey: aggregated_pubkey.to_string(),
                    session_id: id.to_string(),
                    message_id: message_id_nonce.to_string(),
                    participant_pubkey: pub_key.to_string(),
                })?;
                match self.store.get::<PubNonce>(&key, None)? {
                    Some(existing) if existing == *nonce => {
                        // An identical value means the caller is replaying an event whose key
                        // storage commit succeeded before its main-state commit.
                    }
                    Some(_) => return Err(Musig2SignerError::ConflictingParticipantNonce),
                    None => self.store.set(key, nonce.clone(), None)?,
                }
            }
        }

        Ok(())
    }

    fn get_data_for_partial_signatures(
        &self,
        aggregated_pubkey: &PublicKey,
        id: &str,
    ) -> Result<
        HashMap<
            String,
            (
                Vec<u8>,
                SecNonce,
                Option<musig2::secp256k1::Scalar>,
                AggNonce,
            ),
        >,
        Musig2SignerError,
    > {
        let participant_pubkeys = self.get_participant_pub_keys(aggregated_pubkey)?;

        self.validate_partial_nonces(participant_pubkeys, aggregated_pubkey, id)?;

        let aggregated_nonces = self.get_aggregated_nonces(aggregated_pubkey, id)?;
        let message_ids = self.get_message_ids(aggregated_pubkey, id)?;

        let mut data_to_sign = HashMap::new();

        for message_id in message_ids.iter() {
            let aggregated_nonce = aggregated_nonces
                .iter()
                .find(|(msg_id, _)| msg_id == message_id)
                .ok_or_else(|| Musig2SignerError::MissingNonce(message_id.to_string()))?
                .1
                .clone();

            let message = self.get_message(aggregated_pubkey, id, message_id)?;
            let tweak = self.get_tweak(aggregated_pubkey, id, message_id)?;
            let secret_nonce = self.get_secret_nonce(aggregated_pubkey, id, message_id)?;

            data_to_sign.insert(
                message_id.clone(),
                (message, secret_nonce, tweak, aggregated_nonce),
            );
        }

        Ok(data_to_sign)
    }

    fn get_data_for_partial_signature(
        &self,
        aggregated_pubkey: &PublicKey,
        id: &str,
        message_id: &str,
    ) -> Result<
        (
            Vec<u8>,
            SecNonce,
            Option<musig2::secp256k1::Scalar>,
            AggNonce,
        ),
        Musig2SignerError,
    > {
        let participant_pubkeys = self.get_participant_pub_keys(aggregated_pubkey)?;

        self.validate_partial_nonces(participant_pubkeys, aggregated_pubkey, id)?;

        let aggregated_nonces = self.get_aggregated_nonces(aggregated_pubkey, id)?;
        let aggregated_nonce = aggregated_nonces
            .iter()
            .find(|(msg_id, _)| msg_id == message_id)
            .ok_or_else(|| Musig2SignerError::MissingNonce(message_id.to_string()))?
            .1
            .clone();

        let message = self.get_message(aggregated_pubkey, id, message_id)?;
        let tweak = self.get_tweak(aggregated_pubkey, id, message_id)?;
        let secret_nonce = self.get_secret_nonce(aggregated_pubkey, id, message_id)?;

        Ok((message, secret_nonce, tweak, aggregated_nonce))
    }

    fn save_partial_signatures(
        &self,
        aggregated_pubkey: &PublicKey,
        id: &str,
        partial_signatures_to_save: HashMap<PublicKey, Vec<(MessageId, PartialSignature)>>,
    ) -> Result<(), Musig2SignerError> {
        debug!(
            "Saving partial signatures for aggregated pubkey: {}
                with partial signatures: {:?}",
            aggregated_pubkey.to_string(),
            partial_signatures_to_save
        );

        let participant_pubkeys = self.get_participant_pub_keys(aggregated_pubkey)?;

        // partial signatures store all the participants' partial signatures
        if partial_signatures_to_save.len() != participant_pubkeys.len() {
            return Err(Musig2SignerError::InvalidParticipantPartialSignatures);
        }

        let message_ids = self.get_message_ids(aggregated_pubkey, id)?;

        // Validate message coverage and make replays idempotent. A key-first commit can survive
        // while the caller's main-state commit does not, so identical existing signatures are a
        // successful replay; conflicting signatures must still fail.
        for message_id in message_ids.iter() {
            let stored_signatures =
                self.get_partial_signatures(aggregated_pubkey, id, message_id)?;
            for (pub_key, signatures) in &partial_signatures_to_save {
                let signature = signatures
                    .iter()
                    .find(|(mid, _)| mid == message_id)
                    .map(|(_, signature)| signature)
                    .ok_or(Musig2SignerError::InvalidMessageId)?;

                if let Some(existing) = stored_signatures.get(pub_key) {
                    if existing != signature {
                        return Err(Musig2SignerError::ConflictingPartialSignature);
                    }
                }
            }
        }

        // Validate that all partial signatures are valid
        for (pubkey, partial_signatures) in partial_signatures_to_save.iter() {
            let valid = self.verify_partial_signatures(
                aggregated_pubkey,
                id,
                *pubkey,
                partial_signatures.clone(),
            )?;
            if !valid {
                return Err(Musig2SignerError::InvalidPartialSignature);
            }
        }

        // Save the partial signatures
        for (pubkey, sigs) in partial_signatures_to_save {
            for (message_id, sig) in sigs {
                self.store.set(
                    self.get_key(StoreKey::MuSig2PartialSignature {
                        aggregated_pubkey: aggregated_pubkey.to_string(),
                        session_id: id.to_string(),
                        message_id: message_id.to_string(),
                        participant_pubkey: pubkey.to_string(),
                    })?,
                    sig,
                    None,
                )?;
            }
        }

        Ok(())
    }

    fn get_aggregated_signature(
        &self,
        aggregated_pubkey: &PublicKey,
        id: &str,
        message_id: &str,
    ) -> Result<Signature, Musig2SignerError> {
        let participant_pubkeys = self.get_participant_pub_keys(aggregated_pubkey)?;

        let quantity_of_pub_nonces =
            self.quantity_of_pub_nonces(aggregated_pubkey, id, message_id)?;

        let partial_signatures = self.get_partial_signatures(aggregated_pubkey, id, message_id)?;

        let message = self.get_message(aggregated_pubkey, id, message_id)?;

        if quantity_of_pub_nonces != participant_pubkeys.len() {
            error!(
                "Participant pub nonces count mismatch: expected {}, got {}",
                participant_pubkeys.len(),
                quantity_of_pub_nonces
            );
            error!(
                "Aggregated pubkey: {}, session id: {}, message id: {}",
                aggregated_pubkey.to_string(),
                id,
                message_id
            );
            return Err(Musig2SignerError::IncompleteParticipantNonces);
        }

        if partial_signatures.len() != participant_pubkeys.len() {
            return Err(Musig2SignerError::InvalidParticipantPartialSignatures);
        }

        let tweak = self.get_tweak(aggregated_pubkey, id, message_id)?;
        let key_agg_ctx = self.get_key_agg_context(aggregated_pubkey, tweak)?;
        let aggregated_nonce = self.get_aggregated_nonce(aggregated_pubkey, id, message_id)?;

        let mut partial_signatures_vec = Vec::new();

        for pubkey in participant_pubkeys.iter() {
            let part_sig = partial_signatures
                .get(pubkey)
                .ok_or(Musig2SignerError::InvalidParticipantPartialSignatures)?;
            partial_signatures_vec.push(*part_sig);
        }

        let aggregated_signature: Vec<u8> = aggregate_partial_signatures(
            &key_agg_ctx,
            &aggregated_nonce,
            partial_signatures_vec,
            &message,
        )
        .map_err(|_| Musig2SignerError::InvalidSignature)?;

        let signature = Signature::from_slice(&aggregated_signature)
            .map_err(|_| Musig2SignerError::InvalidSignature)?;

        Ok(signature)
    }

    fn verify_partial_signatures(
        &self,
        aggregated_pubkey: &PublicKey,
        id: &str,
        pubkey: PublicKey,
        partial_signatures: Vec<(String, PartialSignature)>,
    ) -> Result<bool, Musig2SignerError> {
        let participant_pubkeys = self.get_participant_pub_keys(aggregated_pubkey)?;

        let message_ids = self.get_message_ids(aggregated_pubkey, id)?;

        if !participant_pubkeys.contains(&pubkey) {
            return Err(Musig2SignerError::InvalidPublicKey);
        }

        // The aggregated nonce and the signer's own nonce are needed to verify, so all nonces must be present
        self.validate_partial_nonces(participant_pubkeys, aggregated_pubkey, id)?;

        let mut data_to_iterate = HashMap::new();

        for message_id in message_ids.iter() {
            let message = self.get_message(aggregated_pubkey, id, message_id)?;
            let aggregated_nonce = self.get_aggregated_nonce(aggregated_pubkey, id, message_id)?;
            let tweak = self.get_tweak(aggregated_pubkey, id, message_id)?;
            let pub_nonce = self
                .get_pub_nonce(aggregated_pubkey, id, message_id, &pubkey)?
                .ok_or_else(|| Musig2SignerError::MissingNonce(message_id.to_string()))?;

            data_to_iterate.insert(
                message_id.clone(),
                (message, aggregated_nonce, pub_nonce, tweak),
            );
        }

        let individual_pubkey = to_musig_pubkey(pubkey)?;

        for (message_id, partial_signature) in partial_signatures {
            let (message, aggregated_nonce, individual_pubnonce, tweak) = data_to_iterate
                .get(&message_id)
                .ok_or(Musig2SignerError::InvalidMessageId)?;

            let key_agg_ctx = self.get_key_agg_context(aggregated_pubkey, *tweak)?;

            let result = verify_partial(
                &key_agg_ctx,
                partial_signature,
                aggregated_nonce,
                individual_pubkey,
                individual_pubnonce,
                message.clone(),
            );

            if result.is_err() {
                return Err(Musig2SignerError::InvalidPartialSignature);
            }
        }

        Ok(true)
    }

    fn verify_final_signature(
        &self,
        message_id: &str,
        final_signature: Signature,
        aggregated_pubkey: PublicKey,
        id: &str,
    ) -> Result<bool, Musig2SignerError> {
        const SIGNATURE_LENGTH: usize = 64;

        let message = self.get_message(&aggregated_pubkey, id, message_id)?;

        if final_signature.serialize().len() != SIGNATURE_LENGTH {
            return Err(Musig2SignerError::InvalidSignatureLength);
        }

        let aggregated_pubkey = to_musig_pubkey(aggregated_pubkey)?;

        let signature: CompactSignature =
            CompactSignature::from_bytes(&final_signature.serialize())
                .map_err(|_| Musig2SignerError::InvalidSignature)?;

        let result = verify_single(aggregated_pubkey, signature, message);

        if result.is_err() {
            return Err(Musig2SignerError::InvalidFinalSignature);
        }

        Ok(true)
    }
}

impl MuSig2Signer {
    pub fn new(store: Rc<Storage>) -> Self {
        Self { store }
    }

    pub fn message_nonce_already_stored(
        &self,
        message_id: &str,
        message: Vec<u8>,
        aggregated_pubkey: &PublicKey,
        id: &str,
    ) -> Result<bool, Musig2SignerError> {
        match self.check_musig_data(aggregated_pubkey)? {
            true => {}
            false => return Err(Musig2SignerError::AggregatedPubkeyNotFound),
        }

        // If message exists then nonces are already generated
        if let Some(stored_message) = self.store.get::<Vec<u8>>(
            self.get_key(StoreKey::MuSig2Message {
                aggregated_pubkey: aggregated_pubkey.to_string(),
                session_id: id.to_string(),
                message_id: message_id.to_string(),
            })?,
            None,
        )? {
            // Check if that nonce was generated for the exact same message
            if stored_message != message {
                return Err(Musig2SignerError::InvalidMessage);
            }
            return Ok(true);
        }

        Ok(false)
    }

    pub fn generate_nonce(
        &self,
        message_id: &str,
        message: Vec<u8>,
        aggregated_pubkey: &PublicKey,
        id: &str,
        tweak: Option<musig2::secp256k1::Scalar>,
        nonce_seed: Zeroizing<[u8; 32]>,
    ) -> Result<(), Musig2SignerError> {
        // This should be checked here, as the method cant know in which context it would be called
        if self.message_nonce_already_stored(message_id, message.clone(), aggregated_pubkey, id)? {
            return Ok(());
        }

        let my_pub_key = self.my_public_key(aggregated_pubkey)?;
        let sec_nonce =
            musig2::SecNonceBuilder::from_pubkey(*nonce_seed, to_musig_pubkey(my_pub_key)?)
                .with_aggregated_pubkey(to_musig_pubkey(*aggregated_pubkey)?)
                .with_message(&message)
                .build();

        let pub_nonce = sec_nonce.public_nonce();

        let mut pub_nonces = HashMap::new();
        pub_nonces.insert(my_pub_key, pub_nonce);

        let data = (message, pub_nonces, sec_nonce, tweak);

        self.save_musig_message_data(message_id, aggregated_pubkey, id, data)?;
        Ok(())
    }

    /// Commit to a nonce for **several** messages, with one transaction
    /// for all of them.
    ///
    /// `generate_nonce` gives each message its own transaction, and
    /// `storage-backend` syncs every transaction, so committing to N
    /// nonces costs N fsyncs in series. No caller commits to one: a
    /// MuSig2 session covers every input of every transaction it is
    /// signing, and for a LeanBolt channel update that is 22 of them,
    /// measured at about 11 ms each. The writes are one logical act
    /// and this lets them share the durability they already needed.
    ///
    /// Each item carries its own seed, as each single-message call
    /// would have had its own: see [`MuSig2Signer::reserve_indices`]
    /// and `KeyManager::generate_nonces`, which is what derives them.
    /// Deriving the seeds is the key manager's job because it is the
    /// half that holds the keystore.
    ///
    /// Idempotent per message, exactly as the single-message form is:
    /// one already stored is skipped rather than replaced, because
    /// replacing a committed nonce is how a signer comes to use two of
    /// them for one message.
    pub fn generate_nonces(
        &self,
        items: &[SeededNonceRequest],
        aggregated_pubkey: &PublicKey,
        id: &str,
    ) -> Result<(), Musig2SignerError> {
        let my_pub_key = self.my_public_key(aggregated_pubkey)?;
        let mut fresh: Vec<(&MessageId, Musig2MessageData)> = Vec::new();
        for (message_id, message, tweak, nonce_seed) in items {
            if self.message_nonce_already_stored(
                message_id,
                message.clone(),
                aggregated_pubkey,
                id,
            )? {
                continue;
            }
            // Built exactly as the per-message form builds it: this
            // message's own seed, the same binding to our key and the
            // aggregated key, and the same message.
            let sec_nonce =
                musig2::SecNonceBuilder::from_pubkey(**nonce_seed, to_musig_pubkey(my_pub_key)?)
                    .with_aggregated_pubkey(to_musig_pubkey(*aggregated_pubkey)?)
                    .with_message(message)
                    .build();
            let mut pub_nonces = HashMap::new();
            pub_nonces.insert(my_pub_key, sec_nonce.public_nonce());
            fresh.push((message_id, (message.clone(), pub_nonces, sec_nonce, *tweak)));
        }
        if fresh.is_empty() {
            return Ok(());
        }

        let transaction_id = self.begin_transaction();
        let ids_key = self.get_key(StoreKey::MuSig2MessageIds {
            aggregated_pubkey: aggregated_pubkey.to_string(),
            session_id: id.to_string(),
        })?;
        // Read once and extended in memory rather than per message:
        // one read instead of N, and the list is written once at the
        // end for the same reason the nonces are.
        let mut message_ids = self
            .store
            .get::<Vec<MessageId>>(ids_key.clone(), transaction_id)?
            .unwrap_or_default();

        for (message_id, data) in fresh {
            self.write_message_data(transaction_id, message_id, aggregated_pubkey, id, data)?;
            message_ids.push(message_id.clone());
        }
        self.store.set(ids_key, message_ids, transaction_id)?;
        self.commit_transaction(transaction_id)?;
        Ok(())
    }

    fn save_musig_message_data(
        &self,
        message_id: &str,
        aggregated_pubkey: &PublicKey,
        id: &str,
        data: Musig2MessageData,
    ) -> Result<(), Musig2SignerError> {
        let transaction_id = self.begin_transaction();
        self.write_message_data(transaction_id, message_id, aggregated_pubkey, id, data)?;

        let message_ids = self.store.get::<Vec<MessageId>>(
            self.get_key(StoreKey::MuSig2MessageIds {
                aggregated_pubkey: aggregated_pubkey.to_string(),
                session_id: id.to_string(),
            })?,
            transaction_id,
        )?;

        let mut message_ids = message_ids.unwrap_or(Vec::new());
        message_ids.push(message_id.to_string());
        self.store.set(
            self.get_key(StoreKey::MuSig2MessageIds {
                aggregated_pubkey: aggregated_pubkey.to_string(),
                session_id: id.to_string(),
            })?,
            message_ids,
            transaction_id,
        )?;

        self.commit_transaction(transaction_id)?;

        Ok(())
    }

    /// One message's records, into a transaction the caller owns.
    ///
    /// Split out of `save_musig_message_data` so that the batch form
    /// writes exactly the same things: two copies of this would be two
    /// places for a record to be forgotten.
    fn write_message_data(
        &self,
        transaction_id: Option<Uuid>,
        message_id: &str,
        aggregated_pubkey: &PublicKey,
        id: &str,
        data: Musig2MessageData,
    ) -> Result<(), Musig2SignerError> {
        self.store.set(
            self.get_key(StoreKey::MuSig2Message {
                aggregated_pubkey: aggregated_pubkey.to_string(),
                session_id: id.to_string(),
                message_id: message_id.to_string(),
            })?,
            data.0,
            transaction_id,
        )?;
        for (pub_key, pub_nonce) in data.1.iter() {
            self.store.set(
                self.get_key(StoreKey::MuSig2PubNonce {
                    aggregated_pubkey: aggregated_pubkey.to_string(),
                    session_id: id.to_string(),
                    message_id: message_id.to_string(),
                    participant_pubkey: pub_key.to_string(),
                })?,
                pub_nonce.clone(),
                transaction_id,
            )?;
        }
        self.store.set(
            self.get_key(StoreKey::MuSig2SecretNonce {
                aggregated_pubkey: aggregated_pubkey.to_string(),
                session_id: id.to_string(),
                message_id: message_id.to_string(),
            })?,
            data.2,
            transaction_id,
        )?;
        if let Some(tweak_value) = data.3 {
            self.store.set(
                self.get_key(StoreKey::MuSig2Tweak {
                    aggregated_pubkey: aggregated_pubkey.to_string(),
                    session_id: id.to_string(),
                    message_id: message_id.to_string(),
                })?,
                tweak_value.to_be_bytes(),
                transaction_id,
            )?;
        }
        Ok(())
    }

    fn get_aggregated_nonces(
        &self,
        aggregated_pubkey: &PublicKey,
        id: &str,
    ) -> Result<Vec<(MessageId, AggNonce)>, Musig2SignerError> {
        let mut aggregated_nonces: Vec<(MessageId, AggNonce)> = Vec::new();
        let message_ids = self.get_message_ids(aggregated_pubkey, id)?;

        for message_id in message_ids.iter() {
            aggregated_nonces.push((
                message_id.clone(),
                self.get_aggregated_nonce(aggregated_pubkey, id, message_id)?,
            ));
        }

        Ok(aggregated_nonces)
    }

    fn get_aggregated_nonce(
        &self,
        aggregated_pubkey: &PublicKey,
        id: &str,
        message_id: &str,
    ) -> Result<AggNonce, Musig2SignerError> {
        let participant_pubkeys = self.get_participant_pub_keys(aggregated_pubkey)?;

        let mut ordered_pub_nonces = Vec::new();

        for participant_key in participant_pubkeys.iter() {
            if let Some(nonce) =
                self.get_pub_nonce(aggregated_pubkey, id, message_id, participant_key)?
            {
                ordered_pub_nonces.push(nonce);
            }
        }

        let aggregated_nonce = AggNonce::sum(ordered_pub_nonces);

        Ok(aggregated_nonce)
    }

    pub fn get_index(&self, aggregated_pubkey: &PublicKey) -> Result<u32, Musig2SignerError> {
        Ok(self.reserve_indices(aggregated_pubkey, 1)?[0])
    }

    /// Take `how_many` consecutive nonce-generation indices at once.
    ///
    /// `get_index` is this with `how_many` of 1, and that is the only
    /// reason this exists: a caller generating a whole session's
    /// nonces would otherwise pay one transaction --- one fsync ---
    /// per index, before paying another per nonce. Taking them in one
    /// go keeps every index used exactly once and in the same order,
    /// so the nonces that come out are the ones the one-at-a-time
    /// path would have produced.
    pub fn reserve_indices(
        &self,
        aggregated_pubkey: &PublicKey,
        how_many: usize,
    ) -> Result<Vec<u32>, Musig2SignerError> {
        if how_many == 0 {
            return Ok(Vec::new());
        }
        let my_pub_key = self.my_public_key(aggregated_pubkey)?;
        let key_index_used_by_me = self.get_key(StoreKey::IndexForNonceGeneration(my_pub_key))?;

        // Atomic transaction: increment and return nonce index, using a closure just for readability
        let indices = {
            let db_tx_id = self.begin_transaction();

            let current_index = self.store.get::<u32>(&key_index_used_by_me, db_tx_id)?;
            let first = current_index.map_or(0, |idx| idx + 1);
            // The last one handed out is what the store must remember,
            // so that a crash in the middle never hands one out twice.
            let last = u32::try_from(how_many)
                .ok()
                .and_then(|n| first.checked_add(n - 1))
                .ok_or(Musig2SignerError::NonceIndexExhausted)?;
            self.store
                .set(key_index_used_by_me.clone(), last, db_tx_id)?;

            self.commit_transaction(db_tx_id)?;

            (first..=last).collect::<Vec<u32>>()
        };

        Ok(indices)
    }

    pub fn my_public_key(
        &self,
        aggregated_pubkey: &PublicKey,
    ) -> Result<PublicKey, Musig2SignerError> {
        match self.store.get(
            self.get_key(StoreKey::MuSig2MyPublicKey {
                aggregated_pubkey: aggregated_pubkey.to_string(),
            })?,
            None,
        )? {
            Some(result) => Ok(result),
            None => Err(Musig2SignerError::AggregatedPubkeyNotFound),
        }
    }

    pub fn get_participant_pub_keys(
        &self,
        aggregated_pubkey: &PublicKey,
    ) -> Result<Vec<PublicKey>, Musig2SignerError> {
        match self.store.get(
            self.get_key(StoreKey::MuSig2ParticipantPubKeys {
                aggregated_pubkey: aggregated_pubkey.to_string(),
            })?,
            None,
        )? {
            Some(result) => Ok(result),
            None => Err(Musig2SignerError::AggregatedPubkeyNotFound),
        }
    }

    fn get_tweak(
        &self,
        aggregated_pubkey: &PublicKey,
        id: &str,
        message_id: &str,
    ) -> Result<Option<musig2::secp256k1::Scalar>, Musig2SignerError> {
        match self.store.get::<[u8; 32]>(
            self.get_key(StoreKey::MuSig2Tweak {
                aggregated_pubkey: aggregated_pubkey.to_string(),
                session_id: id.to_string(),
                message_id: message_id.to_string(),
            })?,
            None,
        )? {
            Some(result) => {
                let tweak = musig2::secp256k1::Scalar::from_be_bytes(result)?;
                Ok(Some(tweak))
            }
            None => Ok(None),
        }
    }

    fn get_secret_nonce(
        &self,
        aggregated_pubkey: &PublicKey,
        id: &str,
        message_id: &str,
    ) -> Result<SecNonce, Musig2SignerError> {
        match self.store.get::<SecNonce>(
            self.get_key(StoreKey::MuSig2SecretNonce {
                aggregated_pubkey: aggregated_pubkey.to_string(),
                session_id: id.to_string(),
                message_id: message_id.to_string(),
            })?,
            None,
        )? {
            Some(result) => Ok(result),
            None => Err(Musig2SignerError::InvalidMessageId),
        }
    }

    fn get_partial_signatures(
        &self,
        aggregated_pubkey: &PublicKey,
        id: &str,
        message_id: &str,
    ) -> Result<HashMap<PublicKey, PartialSignature>, Musig2SignerError> {
        let mut partial_signatures = HashMap::new();
        let result = self.store.partial_compare::<PartialSignature>(
            &self
                .get_key(StoreKey::MuSig2PartialSignatures {
                    aggregated_pubkey: aggregated_pubkey.to_string(),
                    session_id: id.to_string(),
                    message_id: message_id.to_string(),
                })?
                .to_scan_prefix(),
            None,
        )?;

        for (key, partial_signature) in result {
            let pubkey_str = key.split('/').next_back().unwrap_or("");
            let pubkey = PublicKey::from_str(pubkey_str)
                .map_err(|_| Musig2SignerError::CantReconstructValue("PublicKey".to_string()))?;
            partial_signatures.insert(pubkey, partial_signature);
        }

        Ok(partial_signatures)
    }

    fn get_message(
        &self,
        aggregated_pubkey: &PublicKey,
        id: &str,
        message_id: &str,
    ) -> Result<Vec<u8>, Musig2SignerError> {
        match self.store.get::<Vec<u8>>(
            self.get_key(StoreKey::MuSig2Message {
                aggregated_pubkey: aggregated_pubkey.to_string(),
                session_id: id.to_string(),
                message_id: message_id.to_string(),
            })?,
            None,
        )? {
            Some(result) => Ok(result),
            None => Err(Musig2SignerError::InvalidMessageId),
        }
    }

    fn get_pub_nonce(
        &self,
        aggregated_pubkey: &PublicKey,
        id: &str,
        message_id: &str,
        participant_pubkey: &PublicKey,
    ) -> Result<Option<PubNonce>, Musig2SignerError> {
        match self.store.get::<PubNonce>(
            self.get_key(StoreKey::MuSig2PubNonce {
                aggregated_pubkey: aggregated_pubkey.to_string(),
                session_id: id.to_string(),
                message_id: message_id.to_string(),
                participant_pubkey: participant_pubkey.to_string(),
            })?,
            None,
        )? {
            Some(result) => Ok(Some(result)),
            None => Ok(None),
        }
    }

    fn quantity_of_pub_nonces(
        &self,
        aggregated_pubkey: &PublicKey,
        id: &str,
        message_id: &str,
    ) -> Result<usize, Musig2SignerError> {
        let result = self.store.partial_compare_keys(
            &self
                .get_key(StoreKey::MuSig2PubNonces {
                    aggregated_pubkey: aggregated_pubkey.to_string(),
                    session_id: id.to_string(),
                    message_id: message_id.to_string(),
                })?
                .to_scan_prefix(),
            None,
        )?;

        Ok(result.len())
    }

    fn get_message_ids(
        &self,
        aggregated_pubkey: &PublicKey,
        id: &str,
    ) -> Result<Vec<MessageId>, Musig2SignerError> {
        match self.store.get::<Vec<MessageId>>(
            self.get_key(StoreKey::MuSig2MessageIds {
                aggregated_pubkey: aggregated_pubkey.to_string(),
                session_id: id.to_string(),
            })?,
            None,
        )? {
            Some(ids) => Ok(ids),
            None => Err(Musig2SignerError::IdNotFound),
        }
    }

    fn validate_partial_nonces(
        &self,
        participant_pubkeys: Vec<PublicKey>,
        aggregated_pubkey: &PublicKey,
        id: &str,
    ) -> Result<(), Musig2SignerError> {
        let message_ids = self.get_message_ids(aggregated_pubkey, id)?;

        for participant_key in participant_pubkeys.iter() {
            for message_id in message_ids.iter() {
                if !self.store.has_key(
                    self.get_key(StoreKey::MuSig2PubNonce {
                        aggregated_pubkey: aggregated_pubkey.to_string(),
                        session_id: id.to_string(),
                        message_id: message_id.to_string(),
                        participant_pubkey: participant_key.to_string(),
                    })?,
                    None,
                )? {
                    error!(
                        "Participant {} is missing pub nonce for message {}",
                        participant_key, message_id
                    );
                    return Err(Musig2SignerError::IncompleteParticipantNonces);
                }
            }
        }
        Ok(())
    }

    fn save_musig_session_data(
        &self,
        musig2_data: Musig2SessionData,
    ) -> Result<(), Musig2SignerError> {
        debug!(
            "Saving musig session data for aggregated pubkey: {} {:?}",
            musig2_data.0.to_string(),
            musig2_data
        );

        let transaction_id = self.begin_transaction();

        self.store.set(
            self.get_key(StoreKey::MuSig2ParticipantPubKeys {
                aggregated_pubkey: musig2_data.0.to_string(),
            })?,
            musig2_data.1,
            transaction_id,
        )?;
        self.store.set(
            self.get_key(StoreKey::MuSig2MyPublicKey {
                aggregated_pubkey: musig2_data.0.to_string(),
            })?,
            musig2_data.2,
            transaction_id,
        )?;

        self.commit_transaction(transaction_id)?;
        Ok(())
    }

    pub fn get_key_agg_context_aux(
        &self,
        participant_pubkeys: Vec<PublicKey>,
        tweak: Option<musig2::secp256k1::Scalar>,
    ) -> Result<KeyAggContext, Musig2SignerError> {
        let participant_pubkeys = participant_pubkeys
            .iter()
            .map(|pubkey| to_musig_pubkey(*pubkey))
            .collect::<Result<Vec<_>, _>>()?;

        // KeyAggContext::new panics on an empty list instead of returning an error
        if participant_pubkeys.is_empty() {
            return Err(Musig2SignerError::InvalidNumberOfParticipants);
        }

        let key_agg_context = KeyAggContext::new(participant_pubkeys)?;

        match tweak {
            Some(tweak) => key_agg_context
                .with_tweak(tweak, true)
                .map_err(|_| Musig2SignerError::InvalidPublicKey),
            None => Ok(key_agg_context),
        }
    }

    pub fn get_key_agg_context(
        &self,
        aggregated_pubkey: &PublicKey,
        tweak: Option<musig2::secp256k1::Scalar>,
    ) -> Result<KeyAggContext, Musig2SignerError> {
        let participant_pubkeys = self.get_participant_pub_keys(aggregated_pubkey)?;
        self.get_key_agg_context_aux(participant_pubkeys, tweak)
    }

    fn get_key(&self, key: StoreKey) -> Result<StorageKey, StorageError> {
        // Nested under the owning crate's `key_manager` component prefix, per the
        // shared `<component>/<entity>/<id>` key layout. `musig2_key` owns that
        // prefix in one place so it can't drift between arms.
        fn musig2_key<'a>(
            tail: impl IntoIterator<Item = &'a str>,
        ) -> Result<StorageKey, StorageError> {
            StorageKey::new(
                ["key_manager", "musig2"]
                    .into_iter()
                    .map(str::to_string)
                    .chain(tail.into_iter().map(str::to_string)),
            )
        }

        match key {
            StoreKey::IndexForNonceGeneration(pubkey) => {
                musig2_key(["index_for_nonce_generation", pubkey.to_string().as_str()])
            }
            StoreKey::MuSig2ParticipantPubKeys { aggregated_pubkey } => musig2_key([
                "session",
                aggregated_pubkey.as_str(),
                "participant_pub_keys",
            ]),
            StoreKey::MuSig2MyPublicKey { aggregated_pubkey } => {
                musig2_key(["session", aggregated_pubkey.as_str(), "my_public_key"])
            }
            StoreKey::MuSig2MessageIds {
                aggregated_pubkey,
                session_id,
            } => musig2_key([
                "session",
                aggregated_pubkey.as_str(),
                session_id.as_str(),
                "message_ids",
            ]),
            StoreKey::MuSig2PubNonces {
                aggregated_pubkey,
                session_id,
                message_id,
            } => musig2_key([
                "session",
                aggregated_pubkey.as_str(),
                session_id.as_str(),
                message_id.as_str(),
                "pub_nonces",
            ]),
            StoreKey::MuSig2PubNonce {
                aggregated_pubkey,
                session_id,
                message_id,
                participant_pubkey,
            } => musig2_key([
                "session",
                aggregated_pubkey.as_str(),
                session_id.as_str(),
                message_id.as_str(),
                "pub_nonces",
                participant_pubkey.as_str(),
            ]),
            StoreKey::MuSig2SecretNonce {
                aggregated_pubkey,
                session_id,
                message_id,
            } => musig2_key([
                "session",
                aggregated_pubkey.as_str(),
                session_id.as_str(),
                message_id.as_str(),
                "secret_nonce",
            ]),
            StoreKey::MuSig2Tweak {
                aggregated_pubkey,
                session_id,
                message_id,
            } => musig2_key([
                "session",
                aggregated_pubkey.as_str(),
                session_id.as_str(),
                message_id.as_str(),
                "tweak",
            ]),
            StoreKey::MuSig2Message {
                aggregated_pubkey,
                session_id,
                message_id,
            } => musig2_key([
                "session",
                aggregated_pubkey.as_str(),
                session_id.as_str(),
                message_id.as_str(),
                "message",
            ]),
            StoreKey::MuSig2PartialSignatures {
                aggregated_pubkey,
                session_id,
                message_id,
            } => musig2_key([
                "session",
                aggregated_pubkey.as_str(),
                session_id.as_str(),
                message_id.as_str(),
                "partial_signatures",
            ]),
            StoreKey::MuSig2PartialSignature {
                aggregated_pubkey,
                session_id,
                message_id,
                participant_pubkey,
            } => musig2_key([
                "session",
                aggregated_pubkey.as_str(),
                session_id.as_str(),
                message_id.as_str(),
                "partial_signatures",
                participant_pubkey.as_str(),
            ]),
        }
    }

    fn check_musig_data(&self, aggregated_pubkey: &PublicKey) -> Result<bool, Musig2SignerError> {
        Ok(self.store.has_key(
            self.get_key(StoreKey::MuSig2MyPublicKey {
                aggregated_pubkey: aggregated_pubkey.to_string(),
            })?,
            None,
        )?)
    }

    pub(crate) fn aggregate_private_key(
        &self,
        partial_keys_bytes: Zeroizing<Vec<Vec<u8>>>,
        network: Network,
    ) -> Result<(PrivateKey, PublicKey), Musig2SignerError> {
        let secp = musig2::secp256k1::Secp256k1::new();
        let mut partial_secret_keys: Vec<Scalar> = Vec::new(); // Note: Scalar type is responsible for its own memory safety
        let mut partial_public_keys: Vec<musig2::secp256k1::PublicKey> = Vec::new();

        for partial_key_bytes in partial_keys_bytes.iter() {
            let scalar = Scalar::from_slice(partial_key_bytes)?;
            let public_key = musig2::secp256k1::PublicKey::from_secret_key(&secp, scalar.as_ref());
            partial_secret_keys.push(scalar);
            partial_public_keys.push(public_key);
        }

        let ctx = KeyAggContext::new(partial_public_keys)?;
        let aggregated_secret_key: musig2::secp256k1::SecretKey =
            ctx.aggregated_seckey(partial_secret_keys)?;
        let aggregated_public_key = to_bitcoin_pubkey(aggregated_secret_key.public_key(&secp))?;

        // Zeroize the string representation of the secret key after use
        let secret_display = Zeroizing::new(aggregated_secret_key.display_secret().to_string());
        let aggregated_seckey = SecretKey::from_str(&secret_display)?;
        let aggregated_private_key = PrivateKey::new(aggregated_seckey, network);

        Ok((aggregated_private_key, aggregated_public_key))
    }

    // Private local begin transaction wrapper to manage feature flag
    fn begin_transaction(&self) -> Option<Uuid> {
        #[cfg(feature = "transactional")]
        let tx_id = Some(self.store.begin_transaction());
        #[cfg(not(feature = "transactional"))]
        let tx_id = None;

        tx_id
    }

    // Private local commit transaction wrapper, None means no transaction was begun (feature flag off)
    fn commit_transaction(&self, tx_id: Option<Uuid>) -> Result<(), StorageError> {
        if let Some(tx_id) = tx_id {
            self.store.commit_transaction(tx_id)?;
        }

        Ok(())
    }
}
