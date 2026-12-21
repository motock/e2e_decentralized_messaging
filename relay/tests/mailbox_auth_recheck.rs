//! Per-op re-check of a connection's mailbox binding (RELAY-AUTH-14).
//!
//! `ConnectionAuth::is_still_bound` answers whether the key that authenticated for a
//! mailbox is still bound to it, using the device list the caller supplies on that call.
//! Only a linked-device (`B:N`) binding can change, so only that form may read the store.
//!
//! These drive the public `ConnectionAuth` surface directly.

use libsignal_protocol::IdentityKeyPair;
use protocol::device_list::{derive_link_key, DeviceListEntry, SignedDeviceList};
use protocol::relay_auth::sign_relay_auth;
use rand::TryRngCore;
use relay::mailbox_auth::ConnectionAuth;
use relay::ws;

const NONCE: [u8; 16] = [7u8; 16];

fn identity() -> IdentityKeyPair {
    IdentityKeyPair::generate(&mut rand::rngs::OsRng.unwrap_err())
}

fn key_bytes(pair: &IdentityKeyPair) -> Vec<u8> {
    pair.identity_key().serialize().into_vec()
}

/// A primary-signed device list for `primary` listing each `devices` item under its id.
fn signed_list(
    primary: &IdentityKeyPair,
    version: u64,
    devices: &[(u32, &IdentityKeyPair)],
) -> Vec<u8> {
    let mut entries = vec![DeviceListEntry {
        device_id: 0,
        identity_key: key_bytes(primary),
        prekey_bundle: vec![1],
    }];
    entries.extend(devices.iter().map(|(device_id, device)| DeviceListEntry {
        device_id: *device_id,
        identity_key: key_bytes(device),
        prekey_bundle: vec![1],
    }));
    SignedDeviceList::sign(primary, version, entries)
        .expect("device list must sign")
        .to_bytes()
}

/// Authenticates `recipient_id` as `owner`, with `list` as the stored device list.
fn authenticate(
    auth: &mut ConnectionAuth,
    recipient_id: &str,
    owner: &IdentityKeyPair,
    list: Option<Vec<u8>>,
) {
    let signature = sign_relay_auth(owner, recipient_id, &NONCE).expect("sign must succeed");
    auth.authenticate(recipient_id, &NONCE, &key_bytes(owner), &signature, |_| {
        list.clone()
    })
    .expect("authenticate must succeed");
}

#[test]
fn should_report_unauthenticated_mailbox_as_not_bound() {
    let auth = ConnectionAuth::new();

    assert!(!auth.is_still_bound("anything", |_| None));
}

#[test]
fn should_not_consult_device_list_for_bare_mailbox() {
    let owner = identity();
    let bare = ws::b64_encode(&key_bytes(&owner));
    let mut auth = ConnectionAuth::new();
    authenticate(&mut auth, &bare, &owner, None);

    let still_bound = auth.is_still_bound(&bare, |_| panic!("loader must not be called"));

    assert!(still_bound);
}

#[test]
fn should_not_consult_device_list_for_link_mailbox() {
    let owner = identity();
    let link = derive_link_key(&key_bytes(&owner)).expect("link key must derive");
    let mut auth = ConnectionAuth::new();
    authenticate(&mut auth, &link, &owner, None);

    let still_bound = auth.is_still_bound(&link, |_| panic!("loader must not be called"));

    assert!(still_bound);
}

#[test]
fn should_report_linked_device_not_bound_when_list_is_gone() {
    let primary = identity();
    let device = identity();
    let account = ws::b64_encode(&key_bytes(&primary));
    let recipient = format!("{account}:1");
    let list = signed_list(&primary, 1, &[(1, &device)]);
    let mut auth = ConnectionAuth::new();
    authenticate(&mut auth, &recipient, &device, Some(list));

    assert!(!auth.is_still_bound(&recipient, |_| None));
}

#[test]
fn should_report_linked_device_bound_while_list_still_names_it() {
    let primary = identity();
    let device = identity();
    let account = ws::b64_encode(&key_bytes(&primary));
    let recipient = format!("{account}:1");
    let list = signed_list(&primary, 1, &[(1, &device)]);
    let mut auth = ConnectionAuth::new();
    authenticate(&mut auth, &recipient, &device, Some(list.clone()));

    assert!(auth.is_still_bound(&recipient, |_| Some(list.clone())));
}

#[test]
fn should_report_linked_device_not_bound_when_key_is_replaced_in_list() {
    let primary = identity();
    let device = identity();
    let replacement = identity();
    let account = ws::b64_encode(&key_bytes(&primary));
    let recipient = format!("{account}:1");
    let list = signed_list(&primary, 1, &[(1, &device)]);
    let replaced = signed_list(&primary, 2, &[(1, &replacement)]);
    let mut auth = ConnectionAuth::new();
    authenticate(&mut auth, &recipient, &device, Some(list));

    assert!(!auth.is_still_bound(&recipient, |_| Some(replaced.clone())));
}

#[test]
fn should_keep_authorisation_after_failed_recheck_so_relisting_restores_it() {
    let primary = identity();
    let device = identity();
    let account = ws::b64_encode(&key_bytes(&primary));
    let recipient = format!("{account}:1");
    let list = signed_list(&primary, 1, &[(1, &device)]);
    let mut auth = ConnectionAuth::new();
    authenticate(&mut auth, &recipient, &device, Some(list.clone()));
    assert!(!auth.is_still_bound(&recipient, |_| None));

    let still_bound = auth.is_still_bound(&recipient, |_| Some(list.clone()));

    assert!(still_bound);
    assert!(auth.is_authorised(&recipient));
}
