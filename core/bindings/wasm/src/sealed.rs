//! WASM-facing sealed 1:1 encrypt/decrypt and sealed per-device fan-out.
//!
//! These mirror `encrypt_message`, `decrypt_message` and `fanout_encrypt` in the crate root, but
//! each output is additionally sealed to the recipient's identity key (`crypto::sealed_envelope`),
//! so the sender's identity hash and key are not visible on the wire. The ratchet step inside is
//! unchanged; the sealed layer only wraps it.
//!
//! A failure in the sealed layer, or a session with no stored remote identity, surfaces as a
//! `WasmError` with `kind = "Sealed"`. Inner ratchet failures keep the kind their `From`
//! conversion assigns, and fan-out failures keep the `From<FanoutError>` kinds. Messages are
//! fixed variant names: no key or payload bytes ever cross into an error.

use wasm_bindgen::prelude::*;

use crypto::ratchet_session::SealedSessionError;
use crypto::sealed_envelope::{open_envelope, seal_envelope_for_key_bytes};

use crate::{block_on, FanoutEnvelope, FanoutHandle, IdentityHandle, SessionHandle, WasmError};

/// The `WasmError::kind` for failures of the sealed layer itself.
const KIND: &str = "Sealed";

/// Encrypt `plaintext` on an established sender session and seal the ratchet envelope to the
/// peer's identity key. The sealed output does not expose the sender's identity hash or key.
///
/// # Errors
///
/// Returns `WasmError` with `kind = "Sealed"` and message `NoRemoteIdentity` if the session is
/// receiver-only (no stored peer identity to seal to), or `Seal` if the sealed layer cannot be
/// built. Returns the `Session` kind from the inner ratchet step otherwise. Never panics.
#[wasm_bindgen]
pub fn encrypt_message_sealed(
    session: &mut SessionHandle,
    plaintext: &[u8],
) -> Result<Vec<u8>, WasmError> {
    block_on(async {
        session
            .inner
            .encrypt_sealed(plaintext)
            .await
            .map_err(sealed_error)
    })
}

/// Open a sealed envelope produced by [`encrypt_message_sealed`] on a receiver session and
/// decrypt the ratchet envelope inside it, returning the plaintext. Fails closed: no plaintext is
/// produced on any error.
///
/// # Errors
///
/// Returns `WasmError` with `kind = "Sealed"` and message `Seal` if the input is not a sealed
/// envelope for this device, is truncated, or fails authentication (including tampering). An
/// unsealed ratchet envelope is rejected here as well. Returns the `Session` kind if the inner
/// ratchet step fails. Never panics.
#[wasm_bindgen]
pub fn decrypt_message_sealed(
    session: &mut SessionHandle,
    sealed: &[u8],
) -> Result<Vec<u8>, WasmError> {
    block_on(async {
        session
            .inner
            .decrypt_sealed(sealed)
            .await
            .map_err(sealed_error)
    })
}

/// A decrypted 1:1 message together with the device that sent it, as returned by
/// [`decrypt_message_sealed_with_sender`].
#[wasm_bindgen]
pub struct SealedMessage {
    plaintext: Vec<u8>,
    sender_identity_key: Vec<u8>,
}

#[wasm_bindgen]
impl SealedMessage {
    /// The decrypted message.
    #[wasm_bindgen(getter)]
    pub fn plaintext(&self) -> Vec<u8> {
        self.plaintext.clone()
    }

    /// The sending device's serialized public identity key (33 bytes), as authenticated by the
    /// ratchet. For a linked device this is that device's own key, not its account's.
    #[wasm_bindgen(getter)]
    pub fn sender_identity_key(&self) -> Vec<u8> {
        self.sender_identity_key.clone()
    }
}

impl std::fmt::Debug for SealedMessage {
    /// Redacted: neither the plaintext nor the key is ever formatted.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SealedMessage").finish_non_exhaustive()
    }
}

/// [`decrypt_message_sealed`], also returning the identity key of the device that sent the
/// message. One receiver session serves every peer, so this is how the caller learns which peer
/// a message came from; the key is the one the ratchet authenticated, never a field the sender
/// wrote. Fails closed: no plaintext and no sender are produced on any error.
///
/// # Errors
///
/// The same as [`decrypt_message_sealed`]. Never panics.
#[wasm_bindgen]
pub fn decrypt_message_sealed_with_sender(
    session: &mut SessionHandle,
    sealed: &[u8],
) -> Result<SealedMessage, WasmError> {
    block_on(async {
        session
            .inner
            .decrypt_sealed_with_sender(sealed)
            .await
            .map(|(plaintext, sender)| SealedMessage {
                plaintext,
                sender_identity_key: sender.serialize().to_vec(),
            })
            .map_err(sealed_error)
    })
}

/// Encrypt `plaintext` once per currently-tracked device, sealing each envelope to its device's
/// identity key. Returns one [`FanoutEnvelope`] per surviving recipient.
///
/// # Errors
///
/// Returns `WasmError` with the `From<FanoutError>` kind (`Fanout`) if the sealed encrypt step
/// fails for a device, including a device whose sealed envelope cannot be built. Never panics.
#[wasm_bindgen]
pub fn fanout_encrypt_sealed(
    handle: &mut FanoutHandle,
    plaintext: &[u8],
) -> Result<Vec<FanoutEnvelope>, WasmError> {
    let ciphertexts = handle
        .inner
        .encrypt_to_all_sealed(plaintext)
        .map_err(WasmError::from)?;

    Ok(ciphertexts
        .into_iter()
        .map(|ciphertext| FanoutEnvelope {
            device_id: ciphertext.device.0,
            envelope: ciphertext.envelope,
        })
        .collect())
}

/// Seal `inner` to the device whose serialized public identity key is `recipient_identity_key`
/// (33 bytes, as returned by `IdentityHandle::public_bytes`). No session is involved: this is the
/// sealed layer on its own, used to hide a group message's cleartext roster from the relay. The
/// output carries no sender field.
///
/// # Errors
///
/// Returns `WasmError` with `kind = "Sealed"` and message `Seal` if the key does not parse or the
/// sealed layer cannot be built. Never panics.
#[wasm_bindgen]
pub fn seal_for_identity(
    recipient_identity_key: &[u8],
    inner: &[u8],
) -> Result<Vec<u8>, WasmError> {
    seal_envelope_for_key_bytes(recipient_identity_key, inner)
        .map_err(|_| WasmError::new(KIND, "Seal"))
}

/// Open an envelope produced by [`seal_for_identity`] for `identity`, returning the inner bytes.
/// Fails closed: nothing is returned on any error.
///
/// # Errors
///
/// Returns `WasmError` with `kind = "Sealed"` and message `Seal` if the input was not sealed to
/// this identity, is truncated, or fails authentication (including tampering). Never panics.
#[wasm_bindgen]
pub fn open_sealed_for_identity(
    identity: &IdentityHandle,
    sealed: &[u8],
) -> Result<Vec<u8>, WasmError> {
    open_envelope(identity.inner.as_libsignal(), sealed).map_err(|_| WasmError::new(KIND, "Seal"))
}

fn sealed_error(err: SealedSessionError) -> WasmError {
    match err {
        SealedSessionError::Session(inner) => WasmError::from(inner),
        SealedSessionError::Seal(_) => WasmError::new(KIND, "Seal"),
        SealedSessionError::NoRemoteIdentity => WasmError::new(KIND, "NoRemoteIdentity"),
    }
}
