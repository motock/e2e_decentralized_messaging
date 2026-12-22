//! Group ID derivation: a group's ID is computed from its creator's identity key.
//!
//! A group ID that anyone could choose freely could be claimed first by someone else: an
//! attacker who learns an ID could invite a victim into "that group" under their own control.
//! Deriving the ID from the creator's key and a random salt means only one creator can ever
//! own a given ID, and anyone holding the salt can check which creator that is.
//!
//! This module is the single definition. Hashed message layout (every field has a fixed
//! length, so the encoding is unambiguous):
//!
//! `SHA-256(b"e2e:group-id:v1" || creator_key (33 bytes) || salt (16 bytes))`, first 16 bytes.
//!
//! The salt is not secret: it travels in every invitation so the invited device can recompute
//! the ID and compare it with the creator the invitation names.

use libsignal_protocol::IdentityKey;
use sha2::{Digest, Sha256};

pub const GROUP_ID_DOMAIN: &[u8] = b"e2e:group-id:v1";
pub const GROUP_ID_LEN: usize = 16;
pub const GROUP_ID_SALT_LEN: usize = 16;
pub const CREATOR_KEY_LEN: usize = 33;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum GroupIdError {
    #[error("creator key is not a 33-byte serialized identity key")]
    BadCreatorKey,
    #[error("group id salt must be 16 bytes")]
    BadSalt,
}

/// Derives the ID of the group that the device holding `creator_key` created with `salt`.
///
/// Both arguments may come from another client, so malformed values yield an error and never
/// panic. A creator key that is not a canonical identity key is refused: one curve point must
/// not be able to own a group under two encodings.
pub fn derive_group_id(
    creator_key: &[u8],
    salt: &[u8],
) -> Result<[u8; GROUP_ID_LEN], GroupIdError> {
    if creator_key.len() != CREATOR_KEY_LEN {
        return Err(GroupIdError::BadCreatorKey);
    }
    let key = IdentityKey::decode(creator_key).map_err(|_| GroupIdError::BadCreatorKey)?;
    if !key.public_key().is_canonical() {
        return Err(GroupIdError::BadCreatorKey);
    }
    if salt.len() != GROUP_ID_SALT_LEN {
        return Err(GroupIdError::BadSalt);
    }
    let digest = Sha256::new()
        .chain_update(GROUP_ID_DOMAIN)
        .chain_update(creator_key)
        .chain_update(salt)
        .finalize();
    let mut group_id = [0u8; GROUP_ID_LEN];
    group_id.copy_from_slice(&digest[..GROUP_ID_LEN]);
    Ok(group_id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use libsignal_protocol::IdentityKeyPair;
    use rand::TryRngCore;

    const SALT: [u8; GROUP_ID_SALT_LEN] = [0x33; GROUP_ID_SALT_LEN];
    const OTHER_SALT: [u8; GROUP_ID_SALT_LEN] = [0x44; GROUP_ID_SALT_LEN];

    fn creator_key() -> Vec<u8> {
        IdentityKeyPair::generate(&mut rand::rngs::OsRng.unwrap_err())
            .identity_key()
            .serialize()
            .to_vec()
    }

    #[test]
    fn should_derive_the_same_id_for_the_same_creator_and_salt() {
        let creator = creator_key();

        assert_eq!(
            derive_group_id(&creator, &SALT),
            derive_group_id(&creator, &SALT)
        );
    }

    #[test]
    fn should_derive_the_first_16_bytes_of_the_documented_hash() {
        let creator = creator_key();
        let mut message = b"e2e:group-id:v1".to_vec();
        message.extend_from_slice(&creator);
        message.extend_from_slice(&SALT);
        let expected = Sha256::digest(&message);

        let group_id = derive_group_id(&creator, &SALT).expect("derive");

        assert_eq!(group_id, expected[..16]);
    }

    #[test]
    fn should_derive_a_different_id_for_another_creator() {
        let first = derive_group_id(&creator_key(), &SALT).expect("derive");
        let second = derive_group_id(&creator_key(), &SALT).expect("derive");

        assert_ne!(first, second);
    }

    #[test]
    fn should_derive_a_different_id_for_another_salt() {
        let creator = creator_key();
        let first = derive_group_id(&creator, &SALT).expect("derive");
        let second = derive_group_id(&creator, &OTHER_SALT).expect("derive");

        assert_ne!(first, second);
    }

    #[test]
    fn should_reject_a_32_byte_creator_key() {
        let creator = creator_key();

        let result = derive_group_id(&creator[..32], &SALT);

        assert_eq!(result, Err(GroupIdError::BadCreatorKey));
    }

    #[test]
    fn should_reject_an_empty_creator_key() {
        assert_eq!(
            derive_group_id(&[], &SALT),
            Err(GroupIdError::BadCreatorKey)
        );
    }

    #[test]
    fn should_reject_a_creator_key_with_the_wrong_type_byte() {
        let mut creator = creator_key();
        creator[0] = 0x07;

        let result = derive_group_id(&creator, &SALT);

        assert_eq!(result, Err(GroupIdError::BadCreatorKey));
    }

    #[test]
    fn should_reject_the_all_zero_creator_key() {
        let mut creator = [0u8; 33];
        creator[0] = 0x05;

        let result = derive_group_id(&creator, &SALT);

        assert_eq!(result, Err(GroupIdError::BadCreatorKey));
    }

    #[test]
    fn should_reject_a_second_encoding_of_a_creator_key() {
        let mut creator = creator_key();
        creator[32] |= 0x80;

        let result = derive_group_id(&creator, &SALT);

        assert_eq!(result, Err(GroupIdError::BadCreatorKey));
    }

    #[test]
    fn should_reject_a_15_byte_salt() {
        let result = derive_group_id(&creator_key(), &SALT[..15]);

        assert_eq!(result, Err(GroupIdError::BadSalt));
    }

    #[test]
    fn should_reject_a_17_byte_salt() {
        let result = derive_group_id(&creator_key(), &[0x33; 17]);

        assert_eq!(result, Err(GroupIdError::BadSalt));
    }

    #[test]
    fn should_reject_an_empty_salt() {
        let result = derive_group_id(&creator_key(), &[]);

        assert_eq!(result, Err(GroupIdError::BadSalt));
    }
}
