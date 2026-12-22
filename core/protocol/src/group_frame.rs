//! Group frame signature: the bytes a device signs to prove it sent a group message.
//!
//! A group ciphertext is readable by every member, so on its own it says nothing about which
//! member wrote it: any holder of the members' public keys can build one. The sending device
//! therefore signs each ciphertext with its identity key, and receivers verify the signature
//! before attributing or showing the message.
//!
//! This module is the single definition of the signed message. Signed message layout (every
//! field before the ciphertext has a fixed length, so the encoding is unambiguous):
//!
//! `b"e2e:group-frame:v1" || group_id (16 bytes) || sender_key (33 bytes) || ciphertext`
//!
//! Binding the group ID stops a member of two groups from moving another member's message from
//! one group into the other. Binding the sender key ties the signature to the key the frame
//! names. The domain tag keeps the signature from being accepted as any other signature this
//! identity key makes (device lists, relay auth, signed prekeys).
//!
//! Signatures are XEdDSA, made with the device's `libsignal` identity key.

use libsignal_protocol::{IdentityKey, IdentityKeyPair};
use rand::TryRngCore;

pub const GROUP_FRAME_DOMAIN: &[u8] = b"e2e:group-frame:v1";
pub const GROUP_ID_LEN: usize = 16;
pub const SENDER_KEY_LEN: usize = 33;
pub const GROUP_FRAME_SIGNATURE_LEN: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum GroupFrameError {
    #[error("group id must be 16 bytes")]
    BadGroupId,
    #[error("group ciphertext is empty")]
    EmptyCiphertext,
    #[error("sender key is not a 33-byte serialized identity key")]
    BadSenderKey,
    #[error("group frame signature is invalid")]
    BadSignature,
    #[error("group frame signing failed")]
    SigningFailed,
}

fn check_fields(group_id: &[u8], ciphertext: &[u8]) -> Result<(), GroupFrameError> {
    if group_id.len() != GROUP_ID_LEN {
        return Err(GroupFrameError::BadGroupId);
    }
    if ciphertext.is_empty() {
        return Err(GroupFrameError::EmptyCiphertext);
    }
    Ok(())
}

/// Signs `ciphertext` for the group `group_id` with the sending device's identity key.
///
/// Returns the 64-byte signature. The sender key bound into the signed message is the public
/// half of `sender`, so a signature can only verify against the key that made it.
pub fn sign_group_frame(
    sender: &IdentityKeyPair,
    group_id: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, GroupFrameError> {
    check_fields(group_id, ciphertext)?;
    let sender_key = sender.identity_key().serialize();
    let signature = sender
        .private_key()
        .calculate_signature_for_multipart_message(
            &[GROUP_FRAME_DOMAIN, group_id, &sender_key, ciphertext],
            &mut rand::rngs::OsRng.unwrap_err(),
        )
        .map_err(|_| GroupFrameError::SigningFailed)?;
    Ok(signature.into_vec())
}

/// Verifies that the device holding `sender_key` signed `ciphertext` for the group `group_id`.
///
/// Every argument is attacker-controlled input: malformed values yield an error and never
/// panic. A signature of the wrong length is [`GroupFrameError::BadSignature`].
///
/// A successful result proves which key signed. It does not prove that key belongs to a member
/// of the group: the caller must check `sender_key` against the group's verified device lists.
///
/// What the caller must still do:
///
/// - **Replay.** A valid frame verifies every time it is delivered, so the receiver must
///   deduplicate.
/// - **Deduplicate on the content, not the signature.** One frame has more than one valid
///   signature encoding, so key the check on sender key, group ID and a hash of the ciphertext,
///   never on the signature or the whole frame.
/// - **Authorship.** A group ciphertext is not bound to its author: a member can sign another
///   member's ciphertext as their own and it verifies. The signature says who delivered the
///   frame. To prove who wrote the text, the sender's key and the group ID must also be inside
///   the encrypted payload and compared after decryption.
pub fn verify_group_frame(
    sender_key: &[u8],
    group_id: &[u8],
    ciphertext: &[u8],
    signature: &[u8],
) -> Result<(), GroupFrameError> {
    check_fields(group_id, ciphertext)?;
    if sender_key.len() != SENDER_KEY_LEN {
        return Err(GroupFrameError::BadSenderKey);
    }
    let key = IdentityKey::decode(sender_key).map_err(|_| GroupFrameError::BadSenderKey)?;
    // A key outside the prime-order subgroup (for example the all-zero point) has signatures
    // anyone can produce without a private key. No honest device generates one.
    if !key.public_key().is_canonical() {
        return Err(GroupFrameError::BadSenderKey);
    }
    if signature.len() != GROUP_FRAME_SIGNATURE_LEN {
        return Err(GroupFrameError::BadSignature);
    }
    if key.public_key().verify_signature_for_multipart_message(
        &[GROUP_FRAME_DOMAIN, group_id, sender_key, ciphertext],
        signature,
    ) {
        Ok(())
    } else {
        Err(GroupFrameError::BadSignature)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GROUP_ID: [u8; GROUP_ID_LEN] = [0x11; GROUP_ID_LEN];
    const OTHER_GROUP_ID: [u8; GROUP_ID_LEN] = [0x22; GROUP_ID_LEN];
    const CIPHERTEXT: &[u8] = b"group ciphertext bytes";

    fn keypair() -> IdentityKeyPair {
        IdentityKeyPair::generate(&mut rand::rngs::OsRng.unwrap_err())
    }

    fn public_bytes(keypair: &IdentityKeyPair) -> Vec<u8> {
        keypair.identity_key().serialize().to_vec()
    }

    fn signed(keypair: &IdentityKeyPair) -> Vec<u8> {
        sign_group_frame(keypair, &GROUP_ID, CIPHERTEXT).expect("signing must succeed")
    }

    #[test]
    fn should_verify_a_signature_from_the_named_sender() {
        let sender = keypair();
        let signature = signed(&sender);

        let result = verify_group_frame(&public_bytes(&sender), &GROUP_ID, CIPHERTEXT, &signature);

        assert_eq!(result, Ok(()));
    }

    #[test]
    fn should_produce_a_64_byte_signature() {
        assert_eq!(signed(&keypair()).len(), GROUP_FRAME_SIGNATURE_LEN);
    }

    #[test]
    fn should_verify_a_one_byte_ciphertext() {
        let sender = keypair();
        let signature = sign_group_frame(&sender, &GROUP_ID, &[0x01]).expect("sign");

        let result = verify_group_frame(&public_bytes(&sender), &GROUP_ID, &[0x01], &signature);

        assert_eq!(result, Ok(()));
    }

    #[test]
    fn should_reject_a_signature_checked_against_another_members_key() {
        let sender = keypair();
        let other_member = keypair();
        let signature = signed(&sender);

        let result = verify_group_frame(
            &public_bytes(&other_member),
            &GROUP_ID,
            CIPHERTEXT,
            &signature,
        );

        assert_eq!(result, Err(GroupFrameError::BadSignature));
    }

    #[test]
    fn should_reject_a_signature_moved_to_another_group() {
        let sender = keypair();
        let signature = signed(&sender);

        let result = verify_group_frame(
            &public_bytes(&sender),
            &OTHER_GROUP_ID,
            CIPHERTEXT,
            &signature,
        );

        assert_eq!(result, Err(GroupFrameError::BadSignature));
    }

    #[test]
    fn should_reject_a_changed_ciphertext() {
        let sender = keypair();
        let signature = signed(&sender);
        let mut changed = CIPHERTEXT.to_vec();
        changed[0] ^= 0x01;

        let result = verify_group_frame(&public_bytes(&sender), &GROUP_ID, &changed, &signature);

        assert_eq!(result, Err(GroupFrameError::BadSignature));
    }

    #[test]
    fn should_reject_a_ciphertext_with_a_byte_appended() {
        let sender = keypair();
        let signature = signed(&sender);
        let mut longer = CIPHERTEXT.to_vec();
        longer.push(0x00);

        let result = verify_group_frame(&public_bytes(&sender), &GROUP_ID, &longer, &signature);

        assert_eq!(result, Err(GroupFrameError::BadSignature));
    }

    #[test]
    fn should_reject_a_changed_signature() {
        let sender = keypair();
        let mut signature = signed(&sender);
        signature[10] ^= 0x01;

        let result = verify_group_frame(&public_bytes(&sender), &GROUP_ID, CIPHERTEXT, &signature);

        assert_eq!(result, Err(GroupFrameError::BadSignature));
    }

    #[test]
    fn should_reject_a_63_byte_signature() {
        let sender = keypair();
        let signature = signed(&sender);

        let result = verify_group_frame(
            &public_bytes(&sender),
            &GROUP_ID,
            CIPHERTEXT,
            &signature[..63],
        );

        assert_eq!(result, Err(GroupFrameError::BadSignature));
    }

    #[test]
    fn should_reject_a_65_byte_signature() {
        let sender = keypair();
        let mut signature = signed(&sender);
        signature.push(0x00);

        let result = verify_group_frame(&public_bytes(&sender), &GROUP_ID, CIPHERTEXT, &signature);

        assert_eq!(result, Err(GroupFrameError::BadSignature));
    }

    #[test]
    fn should_reject_an_empty_signature() {
        let sender = keypair();

        let result = verify_group_frame(&public_bytes(&sender), &GROUP_ID, CIPHERTEXT, &[]);

        assert_eq!(result, Err(GroupFrameError::BadSignature));
    }

    #[test]
    fn should_reject_a_relay_auth_signature_over_the_same_bytes() {
        // Domain separation: a signature this key made for another purpose must not verify
        // here, even over bytes an attacker chose to look like a frame.
        let sender = keypair();
        let other_purpose = sender
            .private_key()
            .calculate_signature_for_multipart_message(
                &[
                    b"e2e:relay-auth:v1",
                    &GROUP_ID,
                    &public_bytes(&sender),
                    CIPHERTEXT,
                ],
                &mut rand::rngs::OsRng.unwrap_err(),
            )
            .expect("sign");

        let result = verify_group_frame(
            &public_bytes(&sender),
            &GROUP_ID,
            CIPHERTEXT,
            &other_purpose,
        );

        assert_eq!(result, Err(GroupFrameError::BadSignature));
    }

    #[test]
    fn should_refuse_to_sign_a_15_byte_group_id() {
        let result = sign_group_frame(&keypair(), &[0x11; 15], CIPHERTEXT);

        assert_eq!(result, Err(GroupFrameError::BadGroupId));
    }

    #[test]
    fn should_refuse_to_sign_a_17_byte_group_id() {
        let result = sign_group_frame(&keypair(), &[0x11; 17], CIPHERTEXT);

        assert_eq!(result, Err(GroupFrameError::BadGroupId));
    }

    #[test]
    fn should_refuse_to_sign_an_empty_ciphertext() {
        let result = sign_group_frame(&keypair(), &GROUP_ID, &[]);

        assert_eq!(result, Err(GroupFrameError::EmptyCiphertext));
    }

    #[test]
    fn should_reject_a_15_byte_group_id_on_verify() {
        let sender = keypair();
        let signature = signed(&sender);

        let result =
            verify_group_frame(&public_bytes(&sender), &[0x11; 15], CIPHERTEXT, &signature);

        assert_eq!(result, Err(GroupFrameError::BadGroupId));
    }

    #[test]
    fn should_reject_an_empty_ciphertext_on_verify() {
        let sender = keypair();
        let signature = signed(&sender);

        let result = verify_group_frame(&public_bytes(&sender), &GROUP_ID, &[], &signature);

        assert_eq!(result, Err(GroupFrameError::EmptyCiphertext));
    }

    #[test]
    fn should_reject_a_32_byte_sender_key() {
        let sender = keypair();
        let signature = signed(&sender);

        let result = verify_group_frame(
            &public_bytes(&sender)[..32],
            &GROUP_ID,
            CIPHERTEXT,
            &signature,
        );

        assert_eq!(result, Err(GroupFrameError::BadSenderKey));
    }

    #[test]
    fn should_reject_a_sender_key_with_the_wrong_type_byte() {
        let sender = keypair();
        let signature = signed(&sender);
        let mut wrong_type = public_bytes(&sender);
        wrong_type[0] = 0x07;

        let result = verify_group_frame(&wrong_type, &GROUP_ID, CIPHERTEXT, &signature);

        assert_eq!(result, Err(GroupFrameError::BadSenderKey));
    }

    #[test]
    fn should_reject_an_empty_sender_key() {
        let sender = keypair();
        let signature = signed(&sender);

        let result = verify_group_frame(&[], &GROUP_ID, CIPHERTEXT, &signature);

        assert_eq!(result, Err(GroupFrameError::BadSenderKey));
    }
}
