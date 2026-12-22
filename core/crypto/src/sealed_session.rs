//! Sealed encrypt / decrypt for [`DoubleRatchetSession`].
//!
//! Declared as a child module of `ratchet_session` so it can read the session's private fields
//! (`identity`, `store`, `remote_address`) without widening their visibility. The inner
//! envelope is the ratchet's wire format; the outer layer is [`crate::sealed_envelope`], keyed
//! to the recipient's identity key. The plaintext is padded by [`crate::message_padding`] before
//! it enters the ratchet, so the sealed length reveals only the 256-byte size bucket.

use std::fmt;

use super::*;
use crate::message_padding::{pad, unpad};
use crate::sealed_envelope::{open_envelope, seal_envelope, SealedEnvelopeError};

/// Errors from [`DoubleRatchetSession::encrypt_sealed`] and
/// [`DoubleRatchetSession::decrypt_sealed`]. Messages never include key or payload bytes.
#[derive(Debug)]
pub enum SealedSessionError {
    /// The sealed layer could not be built or opened.
    Seal(SealedEnvelopeError),
    /// The inner ratchet step failed.
    Session(SessionError),
    /// No identity key is stored for the remote address (receiver-only session, or not established).
    NoRemoteIdentity,
}

impl fmt::Display for SealedSessionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Seal(_) => write!(f, "sealed envelope could not be built or opened"),
            Self::Session(_) => write!(f, "session step failed inside the sealed envelope"),
            Self::NoRemoteIdentity => write!(f, "no remote identity is stored for this session"),
        }
    }
}

impl std::error::Error for SealedSessionError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Seal(error) => Some(error),
            Self::Session(error) => Some(error),
            Self::NoRemoteIdentity => None,
        }
    }
}

impl DoubleRatchetSession {
    /// Encrypt `plaintext` for the peer and seal the ratchet envelope to the peer's identity key,
    /// so the sender's identity hash and key are not visible in the output.
    ///
    /// The plaintext is padded to a multiple of [`PADDING_BLOCK`](crate::message_padding) bytes
    /// before the ratchet step, so the sealed length reveals only the size bucket.
    ///
    /// The remote identity is resolved before the ratchet is advanced, so a receiver-only
    /// session fails with [`SealedSessionError::NoRemoteIdentity`] without consuming a message key.
    pub async fn encrypt_sealed(
        &mut self,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, SealedSessionError> {
        let remote_key = self.remote_identity_key().await?;
        let padded = Zeroizing::new(pad(plaintext));
        let inner = self
            .encrypt(&padded)
            .await
            .map_err(SealedSessionError::Session)?;
        seal_envelope(&remote_key, &inner).map_err(SealedSessionError::Seal)
    }

    /// Open a sealed envelope produced by [`encrypt_sealed`](Self::encrypt_sealed), decrypt the
    /// ratchet envelope inside it, and strip the padding. An unsealed envelope fails at the sealed
    /// layer and never reaches the ratchet. A sealed envelope whose inner message is not validly
    /// padded (including an unpadded message from a pre-padding client) is rejected as
    /// [`SealedEnvelopeError::Malformed`]; there is no fallback to the unpadded form.
    pub async fn decrypt_sealed(&mut self, sealed: &[u8]) -> Result<Vec<u8>, SealedSessionError> {
        self.decrypt_sealed_with_sender(sealed)
            .await
            .map(|(plaintext, _sender)| plaintext)
    }

    /// [`decrypt_sealed`](Self::decrypt_sealed), also returning the identity key of the device
    /// that sent the message, as authenticated by the ratchet inside the sealed layer.
    pub async fn decrypt_sealed_with_sender(
        &mut self,
        sealed: &[u8],
    ) -> Result<(Vec<u8>, IdentityKey), SealedSessionError> {
        let inner = open_envelope(&self.identity, sealed).map_err(SealedSessionError::Seal)?;
        let (padded, sender) = self
            .decrypt_with_sender(&inner)
            .await
            .map_err(SealedSessionError::Session)?;
        let padded = Zeroizing::new(padded);
        unpad(&padded)
            .map(|plaintext| (plaintext.to_vec(), sender))
            .ok_or(SealedSessionError::Seal(SealedEnvelopeError::Malformed))
    }

    async fn remote_identity_key(&self) -> Result<IdentityKey, SealedSessionError> {
        let remote = self
            .remote_address
            .as_ref()
            .ok_or(SealedSessionError::NoRemoteIdentity)?;
        self.store
            .identity_store
            .get_identity(remote)
            .await
            .map_err(|error| SealedSessionError::Session(SessionError::Store(error)))?
            .ok_or(SealedSessionError::NoRemoteIdentity)
    }
}
