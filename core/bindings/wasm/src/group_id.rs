//! WASM-facing group ID derivation: compute a group's ID from its creator's identity key.
//!
//! The derivation is defined once, in `protocol::group_id`; this module only carries bytes
//! across the WASM boundary. Every error path surfaces as a structured [`WasmError`] with
//! `kind = "GroupId"` and the `GroupIdError` variant name as the message. Nothing here panics.

use wasm_bindgen::prelude::*;

use crate::WasmError;

/// The `WasmError::kind` every failure from this module carries.
const KIND: &str = "GroupId";

/// The 16-byte ID of the group that the device whose serialized public identity key is
/// `creator_key` (33 bytes) created with `salt` (16 bytes).
///
/// A creator calls this once, with a fresh random salt, to name a new group. An invited device
/// calls it with the salt from the invitation and the key of the device that sent it, and
/// accepts the invitation's group ID only if it equals the result.
///
/// # Errors
///
/// Returns `WasmError` with `kind = "GroupId"` and message `BadCreatorKey` (not a canonical
/// 33-byte identity key) or `BadSalt` (not 16 bytes).
#[wasm_bindgen]
pub fn derive_group_id(creator_key: &[u8], salt: &[u8]) -> Result<Vec<u8>, WasmError> {
    protocol::group_id::derive_group_id(creator_key, salt)
        .map(|group_id| group_id.to_vec())
        .map_err(|e| WasmError::new(KIND, &format!("{e:?}")))
}
