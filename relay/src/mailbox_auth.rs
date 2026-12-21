//! Mailbox ownership: which owner key may act on which mailbox, and the bounded set of
//! mailboxes one connection has proven it may act on.
//!
//! A connection authenticates by signing a challenge with an identity key. The relay then
//! decides, from the *form* of the recipient id alone, whether that key is bound to the
//! mailbox:
//!
//! - `link:<hex>` is a link mailbox, bound to `derive_link_key(owner_key)`.
//! - `B:N` is a linked-device mailbox. `B` is the account's bare id and `N` a linked
//!   device id; the account's primary-signed device list must list `owner_key` as device `N`.
//! - anything else with no `:` is the bare account mailbox, bound to `b64(owner_key)`.
//!
//! A binding is checked when a connection authenticates and again on every owner-only op
//! ([`ConnectionAuth::is_still_bound`]). Bare and `link:` bindings are fixed by the id itself;
//! a `B:N` binding follows the account's device list as stored at the time of the op, so a
//! removed device or a replaced key stops being served without reconnecting.
//!
//! This module is pure logic: no I/O and no logging. The device-list lookup is injected as
//! a closure so the caller owns the store, and failures are returned as [`AuthFailure`] for
//! the caller to map to wire errors.

use std::collections::HashMap;

use libsignal_protocol::IdentityKey;
use protocol::device_list::{derive_link_key, SignedDeviceList};
use protocol::relay_auth::{verify_relay_auth, RelayAuthError, OWNER_KEY_LEN};

use crate::ws::{b64_decode, b64_encode};

/// Mailboxes one connection may hold authorisation for at the same time.
pub const MAX_AUTHENTICATED_MAILBOXES: usize = 16;

const LINK_PREFIX: &str = "link:";
const MAX_DEVICE_ID_DIGITS: usize = 10;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthFailure {
    BadOwnerKey,
    BadRecipientId,
    BadNonce,
    BadSignature,
    /// The id fits no mailbox form, or a bare or link id does not match the key.
    NotBindable,
    /// A `B:N` id, and no device list is stored for `B` (or the loader failed).
    NoDeviceList,
    /// The stored list is unparseable, or fails verification against `B`.
    BadDeviceList,
    /// The list has no entry with `device_id == N`.
    DeviceNotListed,
    /// The entry for `N` exists, but its identity key is not the owner key.
    DeviceKeyMismatch,
    TooManyMailboxes,
}

/// Checks that `owner_key` may act on `recipient_id`.
///
/// `load_device_list` is called with `B` only for the `B:N` form; the other two forms never
/// reach the store.
pub fn check_binding(
    recipient_id: &str,
    owner_key: &[u8],
    load_device_list: impl FnOnce(&str) -> Option<Vec<u8>>,
) -> Result<(), AuthFailure> {
    if owner_key.len() != OWNER_KEY_LEN {
        return Err(AuthFailure::BadOwnerKey);
    }
    if recipient_id.starts_with(LINK_PREFIX) {
        return check_link_mailbox(recipient_id, owner_key);
    }
    match recipient_id.split_once(':') {
        Some((account, device)) => {
            check_linked_device(account, device, owner_key, load_device_list)
        }
        None => check_bare_mailbox(recipient_id, owner_key),
    }
}

fn check_link_mailbox(recipient_id: &str, owner_key: &[u8]) -> Result<(), AuthFailure> {
    match derive_link_key(owner_key) {
        Ok(expected) if expected.as_str() == recipient_id => Ok(()),
        _ => Err(AuthFailure::NotBindable),
    }
}

fn check_bare_mailbox(recipient_id: &str, owner_key: &[u8]) -> Result<(), AuthFailure> {
    if recipient_id == b64_encode(owner_key) {
        Ok(())
    } else {
        Err(AuthFailure::NotBindable)
    }
}

fn check_linked_device(
    account: &str,
    device: &str,
    owner_key: &[u8],
    load_device_list: impl FnOnce(&str) -> Option<Vec<u8>>,
) -> Result<(), AuthFailure> {
    let device_id = parse_device_id(device).ok_or(AuthFailure::NotBindable)?;
    canonical_account_key(account).ok_or(AuthFailure::NotBindable)?;
    let blob = load_device_list(account).ok_or(AuthFailure::NoDeviceList)?;

    let list = verified_device_list(account, &blob)?;
    let entry = list
        .entries
        .iter()
        .find(|entry| entry.device_id == device_id)
        .ok_or(AuthFailure::DeviceNotListed)?;
    if entry.identity_key.as_slice() == owner_key {
        Ok(())
    } else {
        Err(AuthFailure::DeviceKeyMismatch)
    }
}

/// Parses `blob` as the device list of the account whose bare id is `account` and
/// verifies it against that account's identity key.
///
/// `Err(NotBindable)` when `account` is not a canonical bare id, and `Err(BadDeviceList)`
/// when the blob does not parse, the key does not decode, or the list fails verification.
pub fn verified_device_list(account: &str, blob: &[u8]) -> Result<SignedDeviceList, AuthFailure> {
    let account_key = canonical_account_key(account).ok_or(AuthFailure::NotBindable)?;
    let list = SignedDeviceList::from_bytes(blob).map_err(|_| AuthFailure::BadDeviceList)?;
    let account_identity =
        IdentityKey::decode(&account_key).map_err(|_| AuthFailure::BadDeviceList)?;
    list.verify(&account_identity)
        .map_err(|_| AuthFailure::BadDeviceList)?;
    Ok(list)
}

/// Parses the `N` of a `B:N` id. Canonical decimal only: no sign, no leading zero, no
/// separators, and it must fit in `u32`. `0` is refused by the leading-zero rule, since the
/// primary (device `0`) is addressed by its bare id.
fn parse_device_id(suffix: &str) -> Option<u32> {
    let digits = suffix.as_bytes();
    if digits.is_empty() || digits.len() > MAX_DEVICE_ID_DIGITS {
        return None;
    }
    if !digits.iter().all(u8::is_ascii_digit) || digits[0] == b'0' {
        return None;
    }
    suffix.parse().ok()
}

/// Decodes `B` and accepts it only if it is the canonical encoding of 33 bytes.
fn canonical_account_key(account: &str) -> Option<Vec<u8>> {
    let bytes = b64_decode(account).ok()?;
    if bytes.len() != OWNER_KEY_LEN || b64_encode(&bytes) != account {
        return None;
    }
    Some(bytes)
}

/// The mailboxes one connection has authenticated for, bounded by
/// [`MAX_AUTHENTICATED_MAILBOXES`], each with the owner key that authenticated for it.
///
/// Authorisation is not final: [`ConnectionAuth::is_still_bound`] re-checks the binding on
/// every owner-only op. An entry is kept when its re-check fails, so the same connection is
/// served again if the device list names that key again.
///
/// A fresh connection starts empty. Nothing is shared across connections.
#[derive(Debug, Default)]
pub struct ConnectionAuth {
    authorised: HashMap<String, Vec<u8>>,
}

impl ConnectionAuth {
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether this connection has authenticated for `recipient_id`. It does not re-check
    /// the binding; use [`ConnectionAuth::is_still_bound`] before serving an owner-only op.
    pub fn is_authorised(&self, recipient_id: &str) -> bool {
        self.authorised.contains_key(recipient_id)
    }

    /// Whether the key that authenticated for `recipient_id` on this connection is still
    /// bound to it. Bare and link bindings cannot change, so only a `B:N` id reaches
    /// `load_device_list`. `false` for a mailbox this connection never authenticated for.
    pub fn is_still_bound(
        &self,
        recipient_id: &str,
        load_device_list: impl FnOnce(&str) -> Option<Vec<u8>>,
    ) -> bool {
        match self.authorised.get(recipient_id) {
            Some(owner_key) => check_binding(recipient_id, owner_key, load_device_list).is_ok(),
            None => false,
        }
    }

    /// Verifies a relay-auth signature and the owner-key binding, then authorises
    /// `recipient_id` for this connection. On any error the set is left unchanged.
    pub fn authenticate(
        &mut self,
        recipient_id: &str,
        nonce: &[u8],
        owner_key: &[u8],
        signature: &[u8],
        load_device_list: impl FnOnce(&str) -> Option<Vec<u8>>,
    ) -> Result<(), AuthFailure> {
        let is_new_mailbox = !self.authorised.contains_key(recipient_id);
        if is_new_mailbox && self.authorised.len() >= MAX_AUTHENTICATED_MAILBOXES {
            return Err(AuthFailure::TooManyMailboxes);
        }
        verify_relay_auth(owner_key, recipient_id, nonce, signature)
            .map_err(map_relay_auth_error)?;
        check_binding(recipient_id, owner_key, load_device_list)?;
        self.authorised
            .insert(recipient_id.to_owned(), owner_key.to_vec());
        Ok(())
    }
}

fn map_relay_auth_error(error: RelayAuthError) -> AuthFailure {
    match error {
        RelayAuthError::BadOwnerKey => AuthFailure::BadOwnerKey,
        RelayAuthError::BadRecipientId => AuthFailure::BadRecipientId,
        RelayAuthError::BadNonceLength => AuthFailure::BadNonce,
        RelayAuthError::BadSignature | RelayAuthError::SigningFailed => AuthFailure::BadSignature,
    }
}
