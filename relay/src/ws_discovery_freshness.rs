//! The rollback guard for `publish_discovery` (RELAY-AUTH-15).
//!
//! A discovery blob published under a bare account id is that account's primary-signed
//! device list, and `authenticate` binds linked-device mailboxes from it. Publishing is
//! otherwise last-write-wins, so an out-of-date client of the same account could overwrite a
//! newer list with an older one that still names a revoked device. This guard refuses that.
//!
//! The rule, once a verified device list is stored for the account:
//!
//! - A publish must itself be a verified list for the same account, else `InvalidDeviceList`.
//! - Its version must be greater than or equal to the stored version, else `StaleDeviceList`.
//!   Equal is accepted so that clients can re-publish the same list to refresh the 7-day TTL.
//!
//! Nothing is guarded when there is nothing trustworthy to protect: a non-canonical id (such
//! as `link:`), no stored blob, or a stored blob that is not a verified list. A refused
//! publish leaves the stored blob untouched, because the caller returns before the store call.

use tracing::warn;

use super::discovery;
use super::{truncate_id, WsResponse, WsState};
use crate::mailbox_auth::verified_device_list;

/// `None` when the publish may proceed. Otherwise the refusal to send back, logged once at
/// WARN with a truncated recipient id and the reason. Blob bytes, keys and the full id are
/// never logged.
pub(super) fn refuse_if_rollback(
    state: &WsState,
    recipient_id: &str,
    new_blob: &[u8],
) -> Option<WsResponse> {
    // An unreadable or missing blob means there is no verified list to protect.
    let stored = discovery::load_blob(&state.prekeys, recipient_id).ok()?;
    // `verified_device_list` also refuses a non-canonical id, so `link:` and other ids pass.
    let Ok(stored_list) = verified_device_list(recipient_id, &stored) else {
        return None;
    };

    let Ok(new_list) = verified_device_list(recipient_id, new_blob) else {
        warn!(
            recipient = %truncate_id(recipient_id),
            reason = "not a verified device list",
            "ws: discovery publish refused"
        );
        return Some(WsResponse::err("InvalidDeviceList"));
    };
    if new_list.version < stored_list.version {
        warn!(
            recipient = %truncate_id(recipient_id),
            reason = "older version",
            "ws: discovery publish refused"
        );
        return Some(WsResponse::err("StaleDeviceList"));
    }
    None
}
