//! WASM-facing group frame signature: prove and check which device sent a group message.
//!
//! A group ciphertext can be built by anyone who knows the members' public keys, so the sending
//! device signs it and receivers verify before attributing or showing the message. The signed
//! message is defined once, in `protocol::group_frame`; this module only carries bytes across
//! the WASM boundary. Every error path surfaces as a structured [`WasmError`] with
//! `kind = "GroupFrame"` and the `GroupFrameError` variant name as the message: no key,
//! signature or ciphertext bytes ever cross into an error. Nothing here panics.

use wasm_bindgen::prelude::*;

use crate::{IdentityHandle, WasmError};

/// The `WasmError::kind` every failure from this module carries.
const KIND: &str = "GroupFrame";

/// Sign `ciphertext` for the group `group_id` (16 raw bytes) with this device's identity key.
///
/// Returns the 64-byte XEdDSA signature. The signature also covers this identity's public key,
/// so it verifies only against the key that made it.
///
/// # Errors
///
/// Returns `WasmError` with `kind = "GroupFrame"` and message `BadGroupId` if `group_id` is not
/// 16 bytes, or `EmptyCiphertext` if `ciphertext` is empty.
#[wasm_bindgen]
pub fn sign_group_frame(
    identity: &IdentityHandle,
    group_id: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, WasmError> {
    protocol::group_frame::sign_group_frame(identity.inner.as_libsignal(), group_id, ciphertext)
        .map_err(|e| WasmError::new(KIND, &format!("{e:?}")))
}

/// Check that the device whose serialized public identity key is `sender_key` (33 bytes) signed
/// `ciphertext` for the group `group_id`. Fails closed: any problem is an error.
///
/// Success proves which key signed, not that the key belongs to a member of the group. The
/// caller must check `sender_key` against the group's verified device lists.
///
/// # Errors
///
/// Returns `WasmError` with `kind = "GroupFrame"` and message `BadGroupId`, `EmptyCiphertext`,
/// `BadSenderKey` (not a 33-byte identity key) or `BadSignature` (wrong length, wrong key,
/// wrong group, or changed ciphertext).
#[wasm_bindgen]
pub fn verify_group_frame(
    sender_key: &[u8],
    group_id: &[u8],
    ciphertext: &[u8],
    signature: &[u8],
) -> Result<(), WasmError> {
    protocol::group_frame::verify_group_frame(sender_key, group_id, ciphertext, signature)
        .map_err(|e| WasmError::new(KIND, &format!("{e:?}")))
}
