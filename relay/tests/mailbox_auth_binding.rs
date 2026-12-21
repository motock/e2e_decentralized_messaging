//! Owner-key to mailbox binding and per-connection authorisation (RELAY-AUTH).
//!
//! These tests pin the relay's decision about which owner key may authenticate for which
//! recipient id, and the bounded per-connection set those decisions populate.

use libsignal_protocol::IdentityKeyPair;
use protocol::device_list::{DeviceListEntry, SignedDeviceList};
use protocol::relay_auth::sign_relay_auth;
use rand::TryRngCore;
use relay::mailbox_auth::{
    check_binding, AuthFailure, ConnectionAuth, MAX_AUTHENTICATED_MAILBOXES,
};
use relay::ws::b64_encode;

const NONCE: [u8; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];

fn new_identity() -> IdentityKeyPair {
    IdentityKeyPair::generate(&mut rand::rngs::OsRng.unwrap_err())
}

fn public_bytes(pair: &IdentityKeyPair) -> Vec<u8> {
    pair.identity_key().serialize().into_vec()
}

fn bare_id(owner_key: &[u8]) -> String {
    b64_encode(owner_key)
}

fn link_id(owner_key: &[u8]) -> String {
    protocol::device_list::derive_link_key(owner_key).unwrap()
}

fn signed_list(primary: &IdentityKeyPair, device: &IdentityKeyPair) -> Vec<u8> {
    SignedDeviceList::sign(
        primary,
        1,
        vec![
            DeviceListEntry {
                device_id: 0,
                identity_key: public_bytes(primary),
                prekey_bundle: vec![1],
            },
            DeviceListEntry {
                device_id: 1,
                identity_key: public_bytes(device),
                prekey_bundle: vec![1],
            },
        ],
    )
    .unwrap()
    .to_bytes()
}

fn sign(owner: &IdentityKeyPair, recipient_id: &str) -> Vec<u8> {
    sign_relay_auth(owner, recipient_id, &NONCE).unwrap()
}

/// Loader for forms that must never touch the discovery store.
fn no_loader(_: &str) -> Option<Vec<u8>> {
    panic!("device-list loader must not be called for this mailbox form")
}

#[test]
fn should_accept_bare_mailbox_matching_owner_key() {
    let owner = public_bytes(&new_identity());

    let result = check_binding(&bare_id(&owner), &owner, no_loader);

    assert_eq!(result, Ok(()));
}

#[test]
fn should_refuse_bare_mailbox_of_a_different_key() {
    let owner = public_bytes(&new_identity());
    let other = public_bytes(&new_identity());

    let result = check_binding(&bare_id(&other), &owner, no_loader);

    assert_eq!(result, Err(AuthFailure::NotBindable));
}

#[test]
fn should_refuse_alphabetic_name_as_mailbox() {
    let owner = public_bytes(&new_identity());

    let result = check_binding("alice", &owner, no_loader);

    assert_eq!(result, Err(AuthFailure::NotBindable));
}

#[test]
fn should_refuse_owner_key_shorter_than_identity_key() {
    let owner = public_bytes(&new_identity());
    let short = &owner[..32];

    let result = check_binding(&bare_id(short), short, no_loader);

    assert_eq!(result, Err(AuthFailure::BadOwnerKey));
}

#[test]
fn should_accept_link_mailbox_derived_from_owner_key() {
    let owner = public_bytes(&new_identity());

    let result = check_binding(&link_id(&owner), &owner, no_loader);

    assert_eq!(result, Ok(()));
}

#[test]
fn should_refuse_link_mailbox_derived_from_other_key() {
    let owner = public_bytes(&new_identity());
    let other = public_bytes(&new_identity());

    let result = check_binding(&link_id(&other), &owner, no_loader);

    assert_eq!(result, Err(AuthFailure::NotBindable));
}

#[test]
fn should_refuse_link_mailbox_with_uppercase_hex_digest() {
    let owner = public_bytes(&new_identity());
    let uppercase = format!("link:{}", link_id(&owner)[5..].to_uppercase());

    let result = check_binding(&uppercase, &owner, no_loader);

    assert_eq!(result, Err(AuthFailure::NotBindable));
}

#[test]
fn should_accept_linked_device_mailbox_listed_for_owner_key() {
    let primary = new_identity();
    let device = new_identity();
    let list = signed_list(&primary, &device);
    let account = b64_encode(&public_bytes(&primary));

    let result = check_binding(&format!("{account}:1"), &public_bytes(&device), |_| {
        Some(list.clone())
    });

    assert_eq!(result, Ok(()));
}

#[test]
fn should_load_device_list_for_the_account_id() {
    let primary = new_identity();
    let device = new_identity();
    let list = signed_list(&primary, &device);
    let account = b64_encode(&public_bytes(&primary));
    let mut requested = None;

    let _ = check_binding(&format!("{account}:1"), &public_bytes(&device), |id| {
        requested = Some(id.to_owned());
        Some(list.clone())
    });

    assert_eq!(requested, Some(account));
}

#[test]
fn should_refuse_linked_device_absent_from_device_list() {
    let primary = new_identity();
    let device = new_identity();
    let list = signed_list(&primary, &device);
    let account = b64_encode(&public_bytes(&primary));

    let result = check_binding(&format!("{account}:2"), &public_bytes(&device), |_| {
        Some(list.clone())
    });

    assert_eq!(result, Err(AuthFailure::DeviceNotListed));
}

#[test]
fn should_refuse_linked_device_whose_listed_key_differs() {
    let primary = new_identity();
    let device = new_identity();
    let list = signed_list(&primary, &device);
    let account = b64_encode(&public_bytes(&primary));
    let other = public_bytes(&new_identity());

    let result = check_binding(&format!("{account}:1"), &other, |_| Some(list.clone()));

    assert_eq!(result, Err(AuthFailure::DeviceKeyMismatch));
}

#[test]
fn should_refuse_device_id_zero_as_linked_device() {
    let primary = new_identity();
    let account = b64_encode(&public_bytes(&primary));

    let result = check_binding(&format!("{account}:0"), &public_bytes(&primary), no_loader);

    assert_eq!(result, Err(AuthFailure::NotBindable));
}

#[test]
fn should_refuse_device_suffix_with_leading_zero() {
    let primary = new_identity();
    let account = b64_encode(&public_bytes(&primary));

    let result = check_binding(&format!("{account}:01"), &public_bytes(&primary), no_loader);

    assert_eq!(result, Err(AuthFailure::NotBindable));
}

#[test]
fn should_refuse_device_suffix_with_non_digit() {
    let primary = new_identity();
    let account = b64_encode(&public_bytes(&primary));

    let result = check_binding(&format!("{account}:x"), &public_bytes(&primary), no_loader);

    assert_eq!(result, Err(AuthFailure::NotBindable));
}

#[test]
fn should_refuse_device_suffix_that_is_empty() {
    let primary = new_identity();
    let account = b64_encode(&public_bytes(&primary));

    let result = check_binding(&format!("{account}:"), &public_bytes(&primary), no_loader);

    assert_eq!(result, Err(AuthFailure::NotBindable));
}

#[test]
fn should_refuse_device_suffix_with_extra_colon() {
    let primary = new_identity();
    let account = b64_encode(&public_bytes(&primary));

    let result = check_binding(
        &format!("{account}:1:2"),
        &public_bytes(&primary),
        no_loader,
    );

    assert_eq!(result, Err(AuthFailure::NotBindable));
}

#[test]
fn should_refuse_device_suffix_above_u32_range() {
    let primary = new_identity();
    let account = b64_encode(&public_bytes(&primary));

    let result = check_binding(
        &format!("{account}:4294967296"),
        &public_bytes(&primary),
        no_loader,
    );

    assert_eq!(result, Err(AuthFailure::NotBindable));
}

#[test]
fn should_refuse_account_id_in_non_canonical_base64() {
    let primary = new_identity();
    let account = b64_encode(&public_bytes(&primary));
    // `b64_decode` strips spaces, so this decodes to the same 33 bytes but is not the
    // canonical spelling: re-encoding the bytes does not give this string back.
    let spaced = format!("{} {}", &account[..4], &account[4..]);

    let result = check_binding(&format!("{spaced}:1"), &public_bytes(&primary), no_loader);

    assert_eq!(result, Err(AuthFailure::NotBindable));
}

#[test]
fn should_refuse_account_id_that_is_not_33_bytes() {
    let owner = public_bytes(&new_identity());
    let short_account = b64_encode(&[5u8; 32]);

    let result = check_binding(&format!("{short_account}:1"), &owner, no_loader);

    assert_eq!(result, Err(AuthFailure::NotBindable));
}

#[test]
fn should_report_no_device_list_when_loader_returns_none() {
    let primary = new_identity();
    let device = new_identity();
    let account = b64_encode(&public_bytes(&primary));

    let result = check_binding(&format!("{account}:1"), &public_bytes(&device), |_| None);

    assert_eq!(result, Err(AuthFailure::NoDeviceList));
}

#[test]
fn should_report_bad_device_list_when_stored_bytes_are_garbage() {
    let primary = new_identity();
    let device = new_identity();
    let account = b64_encode(&public_bytes(&primary));

    let result = check_binding(&format!("{account}:1"), &public_bytes(&device), |_| {
        Some(b"not a device list".to_vec())
    });

    assert_eq!(result, Err(AuthFailure::BadDeviceList));
}

#[test]
fn should_report_bad_device_list_when_list_belongs_to_another_account() {
    let primary = new_identity();
    let device = new_identity();
    let other_primary = new_identity();
    let foreign_list = signed_list(&other_primary, &device);
    let account = b64_encode(&public_bytes(&primary));

    let result = check_binding(&format!("{account}:1"), &public_bytes(&device), |_| {
        Some(foreign_list.clone())
    });

    assert_eq!(result, Err(AuthFailure::BadDeviceList));
}

#[test]
fn should_authorise_mailbox_after_successful_authentication() {
    let owner = new_identity();
    let recipient = bare_id(&public_bytes(&owner));
    let signature = sign(&owner, &recipient);
    let mut auth = ConnectionAuth::new();

    auth.authenticate(
        &recipient,
        &NONCE,
        &public_bytes(&owner),
        &signature,
        no_loader,
    )
    .unwrap();

    assert!(auth.is_authorised(&recipient));
}

#[test]
fn should_not_authorise_mailbox_after_bad_signature() {
    let owner = new_identity();
    let recipient = bare_id(&public_bytes(&owner));
    let mut auth = ConnectionAuth::new();

    let result = auth.authenticate(
        &recipient,
        &NONCE,
        &public_bytes(&owner),
        &[0u8; 64],
        no_loader,
    );

    assert_eq!(result, Err(AuthFailure::BadSignature));
    assert!(!auth.is_authorised(&recipient));
}

#[test]
fn should_reject_signature_made_over_a_different_recipient_id() {
    let owner = new_identity();
    let recipient = bare_id(&public_bytes(&owner));
    let signature = sign(&owner, &link_id(&public_bytes(&owner)));
    let mut auth = ConnectionAuth::new();

    let result = auth.authenticate(
        &recipient,
        &NONCE,
        &public_bytes(&owner),
        &signature,
        no_loader,
    );

    assert_eq!(result, Err(AuthFailure::BadSignature));
}

#[test]
fn should_reject_nonce_that_is_not_sixteen_bytes() {
    let owner = new_identity();
    let recipient = bare_id(&public_bytes(&owner));
    let signature = sign(&owner, &recipient);
    let mut auth = ConnectionAuth::new();

    let result = auth.authenticate(
        &recipient,
        &NONCE[..15],
        &public_bytes(&owner),
        &signature,
        no_loader,
    );

    assert_eq!(result, Err(AuthFailure::BadNonce));
}

#[test]
fn should_refuse_mailbox_that_fails_binding_even_with_valid_signature() {
    let owner = new_identity();
    let intruder = new_identity();
    let recipient = bare_id(&public_bytes(&intruder));
    let signature = sign(&owner, &recipient);
    let mut auth = ConnectionAuth::new();

    let result = auth.authenticate(
        &recipient,
        &NONCE,
        &public_bytes(&owner),
        &signature,
        no_loader,
    );

    assert_eq!(result, Err(AuthFailure::NotBindable));
}

#[test]
fn should_not_authorise_other_mailbox_of_same_owner_key() {
    let owner = new_identity();
    let bare = bare_id(&public_bytes(&owner));
    let link = link_id(&public_bytes(&owner));
    let signature = sign(&owner, &bare);
    let mut auth = ConnectionAuth::new();
    auth.authenticate(&bare, &NONCE, &public_bytes(&owner), &signature, no_loader)
        .unwrap();

    assert!(!auth.is_authorised(&link));
}

#[test]
fn should_start_connection_with_no_authorised_mailboxes() {
    let owner = new_identity();
    let recipient = bare_id(&public_bytes(&owner));
    let signature = sign(&owner, &recipient);
    let mut first = ConnectionAuth::new();
    first
        .authenticate(
            &recipient,
            &NONCE,
            &public_bytes(&owner),
            &signature,
            no_loader,
        )
        .unwrap();

    let second = ConnectionAuth::new();

    assert!(!second.is_authorised(&recipient));
}

#[test]
fn should_accept_sixteen_distinct_mailboxes_per_connection() {
    let mut auth = ConnectionAuth::new();
    for _ in 0..MAX_AUTHENTICATED_MAILBOXES {
        let owner = new_identity();
        let recipient = bare_id(&public_bytes(&owner));
        let signature = sign(&owner, &recipient);
        auth.authenticate(
            &recipient,
            &NONCE,
            &public_bytes(&owner),
            &signature,
            no_loader,
        )
        .unwrap();
    }

    let owner = new_identity();
    let recipient = bare_id(&public_bytes(&owner));
    let signature = sign(&owner, &recipient);
    let result = auth.authenticate(
        &recipient,
        &NONCE,
        &public_bytes(&owner),
        &signature,
        no_loader,
    );

    assert_eq!(result, Err(AuthFailure::TooManyMailboxes));
}

#[test]
fn should_accept_reauthentication_of_existing_mailbox_at_cap() {
    let mut auth = ConnectionAuth::new();
    let mut first = None;
    for index in 0..MAX_AUTHENTICATED_MAILBOXES {
        let owner = new_identity();
        let recipient = bare_id(&public_bytes(&owner));
        let signature = sign(&owner, &recipient);
        auth.authenticate(
            &recipient,
            &NONCE,
            &public_bytes(&owner),
            &signature,
            no_loader,
        )
        .unwrap();
        if index == 0 {
            first = Some((owner, recipient, signature));
        }
    }
    let (owner, recipient, signature) = first.unwrap();

    let result = auth.authenticate(
        &recipient,
        &NONCE,
        &public_bytes(&owner),
        &signature,
        no_loader,
    );

    assert_eq!(result, Ok(()));
}
