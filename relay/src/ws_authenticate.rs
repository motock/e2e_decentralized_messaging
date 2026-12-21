//! The `authenticate` op and the owner-only gate (RELAY-AUTH).
//!
//! A connection proves it holds an owner key by signing a challenge. The binding decision
//! lives in `mailbox_auth`; this module wires it to the challenge map, the discovery store
//! and the wire responses, and holds the gate that refuses owner-only ops unless the
//! connection has authenticated for that exact mailbox and the binding still holds. The
//! binding is re-read from the discovery store on every owner-only op, so a linked device
//! removed from its account's device list is refused on its next op.

use std::sync::Arc;
use std::time::Duration;

use tracing::{info, warn};

use super::discovery;
use super::{b64_decode, truncate_id, WsResponse, WsState};
use crate::mailbox_auth::{AuthFailure, ConnectionAuth};
use crate::ratelimit::RateLimitError;
use crate::store::StoreError;

/// Handles one `authenticate` request. No proof of work: the signature is the proof.
///
/// Every failure is logged once at WARN with a truncated recipient id and the reason, and
/// the wire error is generic. The challenge is consumed before anything else can fail, so
/// a refused attempt cannot be retried with the same challenge.
pub(super) async fn handle_authenticate(
    state: &Arc<WsState>,
    auth: &mut ConnectionAuth,
    now: Duration,
    recipient_id: String,
    challenge_id: String,
    owner_key: String,
    signature: String,
) -> WsResponse {
    {
        let mut rl = state.rate_limiter.lock().await;
        if let Err(RateLimitError::Exceeded { .. }) = rl.check(recipient_id.as_bytes(), now) {
            warn!(
                recipient = %truncate_id(&recipient_id),
                "ws: rate limit exceeded on authenticate"
            );
            return WsResponse::err("RateLimitExceeded");
        }
    }

    let removed = state.challenges.lock().await.remove(&challenge_id);
    let Some(challenge) = removed else {
        warn!(
            recipient = %truncate_id(&recipient_id),
            reason = "unknown challenge",
            "ws: authenticate refused"
        );
        return WsResponse::err("Unauthorized");
    };

    let (owner_bytes, signature_bytes) = match (b64_decode(&owner_key), b64_decode(&signature)) {
        (Ok(owner), Ok(sig)) => (owner, sig),
        _ => {
            warn!(
                recipient = %truncate_id(&recipient_id),
                reason = "invalid base64",
                "ws: authenticate refused"
            );
            return WsResponse::err("InvalidBase64");
        }
    };

    let result = auth.authenticate(
        &recipient_id,
        challenge.nonce(),
        &owner_bytes,
        &signature_bytes,
        |account| load_device_list(state, account),
    );

    match result {
        Ok(()) => {
            info!(recipient = %truncate_id(&recipient_id), "ws: mailbox authenticated");
            WsResponse::ok_simple()
        }
        Err(failure) => {
            warn!(
                recipient = %truncate_id(&recipient_id),
                reason = ?failure,
                "ws: authenticate refused"
            );
            WsResponse::err(wire_error(failure))
        }
    }
}

/// The account's stored device list, or `None` when it is absent, expired or unreadable.
fn load_device_list(state: &WsState, account: &str) -> Option<Vec<u8>> {
    match discovery::load_blob(&state.prekeys, account) {
        Ok(blob) => Some(blob),
        Err(StoreError::Io(msg)) => {
            warn!("ws: discovery store io error during authenticate: {msg}");
            None
        }
        Err(_) => None,
    }
}

/// Maps a binding failure to its wire error. Only the authorisation cap is distinguishable;
/// every other failure is the same generic `Unauthorized`, so a caller learns nothing about
/// which check failed.
fn wire_error(failure: AuthFailure) -> &'static str {
    match failure {
        AuthFailure::TooManyMailboxes => "TooManyMailboxes",
        _ => "Unauthorized",
    }
}

/// `None` when the op may proceed. Otherwise the `Unauthorized` refusal for an owner-only
/// op on a connection that has not authenticated for `recipient_id`, or whose binding for
/// `recipient_id` no longer holds. The binding is re-checked against the device list stored
/// now. Only enforced when `enforce_mailbox_auth` is set.
pub(super) fn refuse_unless_authorised(
    state: &WsState,
    auth: &ConnectionAuth,
    recipient_id: &str,
    op: &'static str,
) -> Option<WsResponse> {
    if !state.enforce_mailbox_auth {
        return None;
    }
    if auth.is_still_bound(recipient_id, |account| load_device_list(state, account)) {
        return None;
    }
    if auth.is_authorised(recipient_id) {
        warn!(
            recipient = %truncate_id(recipient_id),
            op,
            "ws: owner-only op refused, mailbox binding no longer holds"
        );
    } else {
        warn!(
            recipient = %truncate_id(recipient_id),
            op,
            "ws: unauthenticated owner-only op refused"
        );
    }
    Some(WsResponse::err("Unauthorized"))
}
