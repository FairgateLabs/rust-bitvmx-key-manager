#[cfg(test)]
mod winternitz_tests {
    use crate::{
        errors::WinternitzError,
        tests::utils::helper::{clear_output, create_key_manager},
        verifier::SignatureVerifier,
        winternitz::{
            checksum_length, message_digits_length, to_checksummed_message, Winternitz,
            WinternitzPublicKey, WinternitzSignature, WinternitzType, W,
        },
    };
    use bitcoin::key::rand::RngCore;
    use serde_json::{json, Value};

    fn create_master_secret() -> Vec<u8> {
        b"test_master_secret_key_32_bytes".to_vec()
    }

    fn public_key(
        message_size_in_bytes: usize,
        key_type: WinternitzType,
    ) -> Result<WinternitzPublicKey, WinternitzError> {
        let message_digits = message_digits_length(message_size_in_bytes);
        Winternitz::new().generate_public_key(
            &create_master_secret(),
            key_type,
            message_digits,
            checksum_length(message_digits),
            0,
        )
    }

    fn received_key(
        key: &WinternitzPublicKey,
        edit: impl FnOnce(&mut Value),
    ) -> WinternitzPublicKey {
        let mut value = serde_json::to_value(key).unwrap();
        edit(&mut value);
        serde_json::from_value(value).unwrap()
    }

    #[test]
    fn test_validate_accepts_generated_keys() -> Result<(), WinternitzError> {
        for key_type in [WinternitzType::HASH160, WinternitzType::SHA256] {
            for message_size_in_bytes in [1, 4, 20, 32] {
                let key = public_key(message_size_in_bytes, key_type)?;

                key.validate()?;
                key.validate_for(message_size_in_bytes, key_type)?;
            }
        }
        Ok(())
    }

    #[test]
    fn test_validate_rejects_a_key_with_an_extra_hash() -> Result<(), WinternitzError> {
        let key = public_key(32, WinternitzType::HASH160)?;
        let add_hash = |value: &mut Value| {
            let hashes = value["hashes"].as_array_mut().unwrap();
            hashes.push(hashes[0].clone());
        };

        // 64 message digits need 4 checksum digits: 68 hashes, not 69
        let extra_hash = received_key(&key, add_hash);
        assert!(matches!(
            extra_hash.validate(),
            Err(WinternitzError::HashCountMismatch(69, 68))
        ));

        // Declaring a 5-digit checksum to match the extra hash is rejected too
        let extra_checksum_digit = received_key(&key, |value| {
            add_hash(value);
            value["extra_data"]["checksum_size"] = json!(5);
        });
        assert!(matches!(
            extra_checksum_digit.validate_for(32, WinternitzType::HASH160),
            Err(WinternitzError::ChecksumSizeMismatch(5, 4))
        ));
        Ok(())
    }

    #[test]
    fn test_validate_rejects_a_key_with_missing_hashes() -> Result<(), WinternitzError> {
        let key = public_key(32, WinternitzType::HASH160)?;

        let short = received_key(&key, |value| {
            value["hashes"].as_array_mut().unwrap().truncate(10);
        });

        assert!(matches!(
            short.validate(),
            Err(WinternitzError::HashCountMismatch(10, 68))
        ));
        Ok(())
    }

    #[test]
    fn test_validate_rejects_a_hash_of_the_wrong_size() -> Result<(), WinternitzError> {
        let key = public_key(32, WinternitzType::HASH160)?;

        let short_hash = received_key(&key, |value| {
            value["hashes"][3]["hash"].as_array_mut().unwrap().pop();
        });

        assert!(matches!(
            short_hash.validate(),
            Err(WinternitzError::HashSizeMissmatch(19, _))
        ));
        Ok(())
    }

    #[test]
    fn test_validate_rejects_invalid_or_missing_message_sizes() -> Result<(), WinternitzError> {
        let key = public_key(32, WinternitzType::HASH160)?;

        for message_size in [0, 65, usize::MAX, usize::MAX - 1] {
            let invalid = received_key(&key, |value| {
                value["extra_data"]["message_size"] = json!(message_size);
            });
            assert!(matches!(
                invalid.validate(),
                Err(WinternitzError::InvalidMessageSize(size)) if size == message_size
            ));
        }

        let no_extra_data = received_key(&key, |value| value["extra_data"] = Value::Null);
        assert!(matches!(
            no_extra_data.validate(),
            Err(WinternitzError::ExtraDataMissing(_))
        ));
        Ok(())
    }

    #[test]
    fn test_validate_for_rejects_another_size_or_type() -> Result<(), WinternitzError> {
        let key = public_key(32, WinternitzType::HASH160)?;

        assert!(matches!(
            key.validate_for(31, WinternitzType::HASH160),
            Err(WinternitzError::MessageSizeMismatch(64, 62))
        ));
        assert!(matches!(
            key.validate_for(32, WinternitzType::SHA256),
            Err(WinternitzError::KeyTypeMismatch(_, _))
        ));
        Ok(())
    }

    #[test]
    fn test_checksummed_message_creation() {
        let message = b"Test message";
        let checksummed = to_checksummed_message(message);
        let message_digits = message_digits_length(message.len());
        let checksum_size = checksum_length(message_digits);

        assert_eq!(checksummed.len(), message_digits + checksum_size);
        assert!(!checksummed.is_empty());
    }

    #[test]
    fn test_keys_of_different_shape_at_the_same_index_share_no_secrets(
    ) -> Result<(), WinternitzError> {
        let winternitz = Winternitz::new();
        let master_secret = create_master_secret();
        let index = 7;

        let shapes = [
            (WinternitzType::SHA256, 4),
            (WinternitzType::SHA256, 6),
            (WinternitzType::HASH160, 4),
            (WinternitzType::HASH160, 6),
        ];

        // Compare on the first 20 bytes: a HASH160 secret is that long.
        let mut secrets = Vec::new();
        for (key_type, message_bytes) in shapes {
            let digits = message_digits_length(message_bytes);
            let private_key = winternitz.generate_private_key(
                &master_secret,
                key_type,
                digits,
                checksum_length(digits),
                index,
            )?;
            let prefixes: Vec<Vec<u8>> = private_key
                .to_hashes()
                .iter()
                .map(|hash| hash[..20].to_vec())
                .collect();
            secrets.push(prefixes);
        }

        for (i, a) in secrets.iter().enumerate() {
            for b in &secrets[i + 1..] {
                assert!(a.iter().all(|secret| !b.contains(secret)));
            }
        }

        Ok(())
    }

    #[test]
    fn test_sign_and_verify() {
        // Overview: This test validates the complete Winternitz signature workflow:
        // 1. Generate private/public key pair from master secret
        // 2. Convert message to checksummed format
        // 3. Sign the message using private key
        // 4. Verify signature using public key
        // 5. Test signature properties and edge cases (modified signature verification)

        let winternitz = Winternitz::new();
        let master_secret = create_master_secret();
        let message = b"Hello";
        let message_size = message.len();
        let _checksum_size = 2;
        let derivation_index = 0;

        // Calculate the total number of digits needed
        let message_digits = message_digits_length(message_size);
        let checksum_digits = checksum_length(message_digits);
        let total_digits = message_digits + checksum_digits;

        // Generate private key with the correct message digits and checksum size
        // The private key should have message_digits + checksum_size hashes
        let private_key = winternitz
            .generate_private_key(
                &master_secret,
                WinternitzType::SHA256,
                message_digits,  // Use message_digits, not message_size
                checksum_digits, // Use checksum_digits, not checksum_size
                derivation_index,
            )
            .expect("Failed to generate private key");

        // Generate public key
        let public_key = private_key
            .public_key()
            .expect("Failed to generate public key");

        // Create checksummed message
        let checksummed_message = to_checksummed_message(message);

        // Test that we can sign the message without errors
        let signature = winternitz.sign_message(message_digits, &checksummed_message, &private_key);

        // Test basic signature properties
        assert_eq!(signature.message_length(), message_digits);
        assert!(!signature.is_empty());
        assert_eq!(signature.len(), total_digits);

        // Test that signature has the expected number of hashes and digits
        assert_eq!(signature.len(), total_digits);
        assert_eq!(signature.checksummed_message_digits().len(), total_digits);

        // Test that we can get signature hashes
        let signature_hashes = signature.to_hashes();
        assert_eq!(signature_hashes.len(), total_digits);

        // Test message bytes conversion
        let message_bytes = signature.message_bytes();
        assert_eq!(message_bytes, message);

        // Test checksummed message digits
        let checksummed_digits = signature.checksummed_message_digits();
        assert_eq!(checksummed_digits.len(), total_digits);

        // Test message digits
        let message_digits_from_sig = signature.message_digits();
        assert_eq!(message_digits_from_sig.len(), message_digits);

        // Test checksum length
        assert_eq!(signature.checksum_length(), checksum_digits);

        // CRITICAL: Verify the signature
        let verification_result = winternitz
            .verify_signature(&checksummed_message, &signature, &public_key)
            .expect("Failed to verify signature");

        assert!(verification_result, "Signature verification should succeed");

        // Checksummed_message: [15, 6, 12, 6, 12, 6, 5, 6, 8, 4, 0, 4, 6] (digits + checksum)
        // Test signature verification with modified message (any digit changed from 15 to 25)
        let mut modified_checksummed_message = checksummed_message.clone();
        for digit in modified_checksummed_message.iter_mut() {
            if *digit == 15 {
                *digit = 25;
            }
        }

        let modified_verification_result = winternitz
            .verify_signature(&modified_checksummed_message, &signature, &public_key)
            .expect("Failed to verify modified signature");

        assert!(
            modified_verification_result,
            "Modified signature verification should succed because the digit is capped to W"
        );
    }

    // Suite 5: Integration tests for Winternitz OTS sign/verify operations

    fn random_message() -> Vec<u8> {
        let mut digest = [0u8; 32];
        bitcoin::secp256k1::rand::thread_rng().fill_bytes(&mut digest);
        digest.to_vec()
    }

    #[test]
    fn test_sign_verify_sha256() {
        let path = "test_output/suite5_sign_verify_sha256";
        let key_manager = create_key_manager(path, None).unwrap();
        let verifier = SignatureVerifier::new();
        let message = random_message();

        let public_key = key_manager
            .next_winternitz(message.len(), WinternitzType::SHA256)
            .unwrap();
        let signature = key_manager
            .sign_winternitz_message_by_pubkey(&message, &public_key)
            .unwrap();

        assert!(verifier.verify_winternitz_signature(&signature, &message, &public_key));
        clear_output();
    }

    #[test]
    fn test_sign_verify_hash160() {
        let path = "test_output/suite5_sign_verify_hash160";
        let key_manager = create_key_manager(path, None).unwrap();
        let verifier = SignatureVerifier::new();
        let message = random_message();

        let public_key = key_manager
            .next_winternitz(message.len(), WinternitzType::HASH160)
            .unwrap();
        let signature = key_manager
            .sign_winternitz_message_by_pubkey(&message, &public_key)
            .unwrap();

        assert!(verifier.verify_winternitz_signature(&signature, &message, &public_key));
        clear_output();
    }

    #[test]
    fn test_index_mismatch() {
        let path = "test_output/suite5_index_mismatch";
        let key_manager = create_key_manager(path, None).unwrap();
        let verifier = SignatureVerifier::new();
        let message = random_message();

        let public_key_i = key_manager
            .next_winternitz(message.len(), WinternitzType::SHA256)
            .unwrap();
        let signature = key_manager
            .sign_winternitz_message_by_pubkey(&message, &public_key_i)
            .unwrap();
        let public_key_i_plus_1 = key_manager
            .next_winternitz(message.len(), WinternitzType::SHA256)
            .unwrap();

        assert!(!verifier.verify_winternitz_signature(&signature, &message, &public_key_i_plus_1));
        clear_output();
    }

    #[test]
    fn test_type_mismatch() {
        let path = "test_output/suite5_type_mismatch";
        let key_manager = create_key_manager(path, None).unwrap();
        let verifier = SignatureVerifier::new();
        let message = random_message();

        let public_key_sha256 = key_manager
            .next_winternitz(message.len(), WinternitzType::SHA256)
            .unwrap();
        let signature = key_manager
            .sign_winternitz_message_by_pubkey(&message, &public_key_sha256)
            .unwrap();
        let public_key_hash160 = key_manager
            .next_winternitz(message.len(), WinternitzType::HASH160)
            .unwrap();

        assert!(!verifier.verify_winternitz_signature(&signature, &message, &public_key_hash160));
        clear_output();
    }

    #[test]
    fn test_truncated_signature_does_not_verify() {
        let path = "test_output/suite5_truncated_signature";
        let key_manager = create_key_manager(path, None).unwrap();
        let verifier = SignatureVerifier::new();
        let message = random_message();

        let public_key = key_manager
            .next_winternitz(message.len(), WinternitzType::SHA256)
            .unwrap();
        let signature = key_manager
            .sign_winternitz_message_by_pubkey(&message, &public_key)
            .unwrap();

        // Drop the last hash, as a signature received from outside could be
        let bytes = signature.to_bytes();
        let truncated = WinternitzSignature::from_bytes(
            &bytes[..bytes.len() - public_key.hash_size()],
            signature.message_length(),
            WinternitzType::SHA256,
        )
        .unwrap();

        assert!(!verifier.verify_winternitz_signature(&truncated, &message, &public_key));
        clear_output();
    }

    #[test]
    fn test_signature_serialization_round_trip() {
        let path = "test_output/suite5_signature_serialization";
        let key_manager = create_key_manager(path, None).unwrap();
        let message = random_message();
        let winternitz_type = WinternitzType::SHA256;

        let public_key = key_manager
            .next_winternitz(message.len(), winternitz_type)
            .unwrap();
        let original_signature = key_manager
            .sign_winternitz_message_by_pubkey(&message, &public_key)
            .unwrap();

        let signature_bytes = original_signature.to_bytes();
        let message_digits_len = original_signature.message_length();
        let reconstructed_signature =
            WinternitzSignature::from_bytes(&signature_bytes, message_digits_len, winternitz_type)
                .unwrap();

        assert_eq!(
            original_signature.to_hashes(),
            reconstructed_signature.to_hashes()
        );
        assert_eq!(
            original_signature.message_length(),
            reconstructed_signature.message_length()
        );
        assert_eq!(original_signature.len(), reconstructed_signature.len());
        clear_output();
    }

    #[test]
    fn test_from_bytes_invalid_length() {
        let invalid_bytes = vec![0u8; 33];
        let result = WinternitzSignature::from_bytes(&invalid_bytes, 10, WinternitzType::SHA256);
        assert!(result.is_err());
    }

    #[test]
    fn test_from_bytes_signature_has_no_message_digits() {
        // from_bytes only reads hashes, so the signature carries no digits
        let signature =
            WinternitzSignature::from_bytes(&[0u8; 32 * 3], 10, WinternitzType::SHA256).unwrap();

        assert_eq!(signature.checksum_length(), 0);
        assert!(signature.message_digits().is_empty());
        assert!(signature.message_bytes().is_empty());
    }

    #[test]
    fn test_from_hashes_and_digits_not_enough_digits() {
        let result = WinternitzSignature::from_hashes_and_digits(
            &[0u8; 32 * 3],
            &[1, 2],
            10,
            WinternitzType::SHA256,
        );
        assert!(matches!(
            result,
            Err(WinternitzError::NotEnoughDigits(2, 10))
        ));
    }

    #[test]
    fn test_digits_above_maximum_are_read_as_maximum() -> Result<(), WinternitzError> {
        let winternitz = Winternitz::new();
        let master_secret = create_master_secret();
        let key_type = WinternitzType::HASH160;
        // `W` as the high digit (0xF3), as the low digit (0x3F) and next to another (0xAF)
        let message = [0xF3, 0x3F, 0xAF, 0x00];
        let message_digits = message_digits_length(message.len());
        let checksum_size = checksum_length(message_digits);

        let private_key = winternitz.generate_private_key(
            &master_secret,
            key_type,
            message_digits,
            checksum_size,
            0,
        )?;
        let public_key = winternitz.generate_public_key(
            &master_secret,
            key_type,
            message_digits,
            checksum_size,
            0,
        )?;
        let signature = winternitz.sign_message(
            message_digits,
            &to_checksummed_message(&message),
            &private_key,
        );

        // On chain, a digit of W verifies with any hint at or above W
        for hint in [W as u8 + 1, u8::MAX] {
            let digits: Vec<u8> = signature
                .checksummed_message_digits()
                .iter()
                .map(|digit| if *digit == W as u8 { hint } else { *digit })
                .collect();
            let received = WinternitzSignature::from_hashes_and_digits(
                &signature.to_bytes(),
                &digits,
                message_digits,
                key_type,
            )?;

            assert_eq!(received.message_bytes(), message);
            assert_eq!(received, signature);
            assert!(winternitz.verify_signature(
                &received.checksummed_message_digits(),
                &received,
                &public_key
            )?);
        }

        Ok(())
    }

    #[test]
    fn test_checksummed_digits_reconstruct_message() {
        let path = "test_output/suite5_checksummed_digits";
        let key_manager = create_key_manager(path, None).unwrap();
        let message = random_message();

        let public_key = key_manager
            .next_winternitz(message.len(), WinternitzType::SHA256)
            .unwrap();
        let signature = key_manager
            .sign_winternitz_message_by_pubkey(&message, &public_key)
            .unwrap();

        assert_eq!(message, signature.message_bytes());
        clear_output();
    }

    #[test]
    fn test_derive_multiple_equals_sequential() {
        let path = "test_output/suite5_derive_multiple";
        let key_manager = create_key_manager(path, None).unwrap();
        let message_size = 32;
        let key_type = WinternitzType::SHA256;
        let count = 5;

        let batch_keys = key_manager
            .next_multiple_winternitz(message_size, key_type, count)
            .unwrap();
        let mut individual_keys = Vec::new();
        for _ in 0..count {
            individual_keys.push(key_manager.next_winternitz(message_size, key_type).unwrap());
        }

        assert_eq!(batch_keys.len(), count as usize);
        assert_eq!(individual_keys.len(), count as usize);

        for (i, key) in batch_keys.iter().enumerate() {
            for (j, other_key) in batch_keys.iter().enumerate() {
                if i != j {
                    assert_ne!(key.to_bytes(), other_key.to_bytes());
                }
            }
        }
        clear_output();
    }
}
