//! Sealed 1:1 message encryption for the desktop shell.
//!
//! A 1:1 envelope is sealed to the recipient's identity key before it reaches the relay, so the
//! relay cannot read the sender's identity from it. Receive accepts only the sealed format:
//! there is no fallback to an unsealed envelope.

use core_crypto::ratchet_session::DoubleRatchetSession;

use crate::commands::CommandError;

/// Encrypt `body` for the session's peer and seal the result to the peer's identity key.
pub async fn seal_outgoing(
    session: &mut DoubleRatchetSession,
    body: &[u8],
) -> Result<Vec<u8>, CommandError> {
    session
        .encrypt_sealed(body)
        .await
        .map_err(|err| CommandError::Session(err.to_string()))
}

/// Open a sealed envelope addressed to this device and decrypt the message inside it.
pub async fn open_incoming(
    session: &mut DoubleRatchetSession,
    envelope: &[u8],
) -> Result<Vec<u8>, CommandError> {
    session
        .decrypt_sealed(envelope)
        .await
        .map_err(|err| CommandError::Session(err.to_string()))
}
