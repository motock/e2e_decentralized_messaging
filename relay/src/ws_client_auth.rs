//! `WsRelayClient::authenticate`: proves ownership of a mailbox to the relay (RELAY-AUTH-4).
//!
//! The relay issues a challenge and the client signs its nonce with the owner identity key,
//! so no proof of work is solved here. The signed bytes come from `protocol::relay_auth`,
//! which is the single definition of that message.

use libsignal_protocol::IdentityKeyPair;
use protocol::relay_auth::sign_relay_auth;

use super::{b64_decode, b64_encode, WsClientError, WsRelayClient};

/// Wire layout of a challenge: `context_len(2 BE) || context || nonce(16) || difficulty(4 BE)`.
const CONTEXT_LEN_BYTES: usize = 2;
const NONCE_LEN: usize = 16;
const DIFFICULTY_BYTES: usize = 4;

impl WsRelayClient {
    /// Authenticates this connection as the owner of `recipient_id`.
    ///
    /// `Ok(())` means the relay bound the owner key to the mailbox for this connection. A
    /// refusal is `Err(Relay(<the relay's error>))`, for example `Relay("Unauthorized")`.
    pub async fn authenticate(
        &mut self,
        recipient_id: &str,
        owner: &IdentityKeyPair,
    ) -> Result<(), WsClientError> {
        let req = serde_json::json!({
            "op": "challenge",
            "recipient_id": recipient_id,
        });
        let resp = self.round_trip(req).await?;
        if resp["ok"] != true {
            return Err(relay_error(&resp));
        }
        let challenge_b64 = resp["challenge"]
            .as_str()
            .ok_or_else(|| WsClientError::Relay("missing challenge field".into()))?;
        let challenge_id = resp["challenge_id"]
            .as_str()
            .ok_or_else(|| WsClientError::Relay("missing challenge_id field".into()))?;

        let challenge_wire = b64_decode(challenge_b64)
            .map_err(|e| WsClientError::Decode(format!("challenge wire: {e}")))?;
        let nonce = challenge_nonce(&challenge_wire)?;

        let signature = sign_relay_auth(owner, recipient_id, nonce)
            .map_err(|_| WsClientError::Relay("relay-auth signing failed".into()))?;

        let req = serde_json::json!({
            "op": "authenticate",
            "recipient_id": recipient_id,
            "challenge_id": challenge_id,
            "owner_key": b64_encode(&owner.identity_key().serialize()),
            "signature": b64_encode(&signature),
        });
        let resp = self.round_trip(req).await?;
        if resp["ok"] == true {
            Ok(())
        } else {
            Err(relay_error(&resp))
        }
    }
}

/// The relay's error string, or a generic one when the response carries none.
fn relay_error(resp: &serde_json::Value) -> WsClientError {
    WsClientError::Relay(
        resp["error"]
            .as_str()
            .unwrap_or("unknown error")
            .to_string(),
    )
}

/// Extracts the 16 nonce bytes from a challenge wire. Every index is bounds-checked, so a
/// truncated wire is a decode error rather than a panic.
fn challenge_nonce(wire: &[u8]) -> Result<&[u8], WsClientError> {
    let truncated = || WsClientError::Decode("challenge wire truncated".into());
    let context_len_bytes = wire.get(..CONTEXT_LEN_BYTES).ok_or_else(truncated)?;
    let context_len = u16::from_be_bytes([context_len_bytes[0], context_len_bytes[1]]) as usize;
    let nonce_start = CONTEXT_LEN_BYTES + context_len;
    let nonce_end = nonce_start + NONCE_LEN;
    if wire.len() < nonce_end + DIFFICULTY_BYTES {
        return Err(truncated());
    }
    wire.get(nonce_start..nonce_end).ok_or_else(truncated)
}
