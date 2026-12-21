//! The relay mailbox this device owns.
//!
//! A device drains only its own mailbox, and must prove ownership to the relay before the
//! owner-only ops (`pickup_envelope`) are accepted. The mailbox id is the standard base64 of the
//! device's 33-byte identity public key — the only form the relay binds to a primary device's key.

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use core_crypto::IdentityKeyPair;

use crate::relay_client::{RelayClient, RelayError};

/// The relay mailbox this device owns: standard base64 of its 33-byte identity public key.
pub fn own_mailbox_id(identity: &IdentityKeyPair) -> String {
    B64.encode(identity.identity_key().serialize())
}

/// Authenticate `client` for this device's own mailbox and return the mailbox id to pick up from.
pub async fn authenticate_own_mailbox(
    client: &mut RelayClient,
    identity: &IdentityKeyPair,
) -> Result<String, RelayError> {
    let id = own_mailbox_id(identity);
    client.authenticate(&id, identity).await?;
    Ok(id)
}
