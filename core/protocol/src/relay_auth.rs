//! Relay mailbox-auth message: the bytes a client signs to prove it owns a relay mailbox.
//!
//! This module is the single definition of that message. The relay, the client transport,
//! the desktop client and the WASM binding all call these functions; none of them may
//! re-encode the message.
//!
//! Signed message layout (all lengths are fixed or prefixed, so the encoding is unambiguous):
//!
//! ```text
//! b"e2e:relay-auth:v1" || u32_be(len(recipient_id)) || recipient_id (UTF-8) || nonce (16 bytes)
//! ```
//!
//! The nonce is the raw challenge nonce whose lowercase hex is the `challenge_id` returned by
//! the relay's `challenge` op. Signatures are XEdDSA over this message, made with the owner's
//! `libsignal` identity key.

use libsignal_protocol::{IdentityKey, IdentityKeyPair};
use rand::TryRngCore;

pub const RELAY_AUTH_DOMAIN: &[u8] = b"e2e:relay-auth:v1";
pub const RELAY_AUTH_NONCE_LEN: usize = 16;
pub const MAX_RECIPIENT_ID_LEN: usize = 256;
pub const OWNER_KEY_LEN: usize = 33;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RelayAuthError {
    #[error("recipient id is empty or longer than 256 bytes")]
    BadRecipientId,
    #[error("challenge nonce must be 16 bytes")]
    BadNonceLength,
    #[error("owner key is not a 33-byte serialized identity key")]
    BadOwnerKey,
    #[error("relay-auth signature is invalid")]
    BadSignature,
    #[error("relay-auth signing failed")]
    SigningFailed,
}

/// Builds the bytes a client signs to authenticate for `recipient_id` with challenge `nonce`.
pub fn relay_auth_message(recipient_id: &str, nonce: &[u8]) -> Result<Vec<u8>, RelayAuthError> {
    let id_bytes = recipient_id.as_bytes();
    if id_bytes.is_empty() || id_bytes.len() > MAX_RECIPIENT_ID_LEN {
        return Err(RelayAuthError::BadRecipientId);
    }
    if nonce.len() != RELAY_AUTH_NONCE_LEN {
        return Err(RelayAuthError::BadNonceLength);
    }
    // Cannot fail: the length was capped at MAX_RECIPIENT_ID_LEN above.
    let id_len = u32::try_from(id_bytes.len()).map_err(|_| RelayAuthError::BadRecipientId)?;

    let mut message =
        Vec::with_capacity(RELAY_AUTH_DOMAIN.len() + 4 + id_bytes.len() + nonce.len());
    message.extend_from_slice(RELAY_AUTH_DOMAIN);
    message.extend_from_slice(&id_len.to_be_bytes());
    message.extend_from_slice(id_bytes);
    message.extend_from_slice(nonce);
    Ok(message)
}

/// Signs the relay-auth message for `recipient_id` and `nonce` with the owner's identity key.
pub fn sign_relay_auth(
    owner: &IdentityKeyPair,
    recipient_id: &str,
    nonce: &[u8],
) -> Result<Vec<u8>, RelayAuthError> {
    let message = relay_auth_message(recipient_id, nonce)?;
    let signature = owner
        .private_key()
        .calculate_signature_for_multipart_message(&[&message], &mut rand::rngs::OsRng.unwrap_err())
        .map_err(|_| RelayAuthError::SigningFailed)?;
    Ok(signature.into_vec())
}

/// Verifies that `signature` proves possession of the identity key `owner_key` for
/// `recipient_id` and `nonce`.
///
/// `owner_key` is attacker-controlled input: malformed keys yield
/// [`RelayAuthError::BadOwnerKey`] and never panic.
pub fn verify_relay_auth(
    owner_key: &[u8],
    recipient_id: &str,
    nonce: &[u8],
    signature: &[u8],
) -> Result<(), RelayAuthError> {
    if owner_key.len() != OWNER_KEY_LEN {
        return Err(RelayAuthError::BadOwnerKey);
    }
    let key = IdentityKey::decode(owner_key).map_err(|_| RelayAuthError::BadOwnerKey)?;
    let message = relay_auth_message(recipient_id, nonce)?;
    if key.public_key().verify_signature(&message, signature) {
        Ok(())
    } else {
        Err(RelayAuthError::BadSignature)
    }
}
