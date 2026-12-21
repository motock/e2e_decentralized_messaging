//! A published prekey bundle stays available to every new contact until its owner replaces it.
//!
//! The relay used to delete the bundle on the first lookup, so only one new contact per
//! publication could reach its owner; the next one got `NotFound`.

use std::time::Duration;

use libsignal_protocol::IdentityKeyPair;
use rand::TryRngCore;
use relay::store::{Mailbox, DEFAULT_MAX_ENVELOPES_PER_RECIPIENT};
use relay::ws::{self, WsClientError, WsRelayClient, WsState};

async fn start_enforcing_listener() -> ws::WsListenerHandle {
    let mut state = WsState::new_with(
        Mailbox::new(DEFAULT_MAX_ENVELOPES_PER_RECIPIENT),
        60,
        Duration::from_secs(60),
    );
    state.enforce_mailbox_auth = true;
    ws::start_ws_listener_for_test_with_state(state).await
}

/// A new owner key and its mailbox id (the base64 of the serialized identity key).
fn fresh_mailbox() -> (IdentityKeyPair, String) {
    let key = IdentityKeyPair::generate(&mut rand::rngs::OsRng.unwrap_err());
    let id = ws::b64_encode(&key.identity_key().serialize());
    (key, id)
}

/// Connect as the owner of a fresh mailbox and publish `bundle` under it.
async fn publish_as_owner(handle: &ws::WsListenerHandle, bundle: &[u8]) -> (WsRelayClient, String) {
    let (key, mailbox) = fresh_mailbox();
    let mut owner = WsRelayClient::connect(handle.addr).await.unwrap();
    owner.authenticate(&mailbox, &key).await.unwrap();
    owner.publish_prekey(&mailbox, bundle).await.unwrap();
    (owner, mailbox)
}

#[tokio::test]
async fn a_second_lookup_returns_the_same_bundle() {
    let handle = start_enforcing_listener().await;
    let bundle = vec![0x21u8; 256];
    let (mut owner, mailbox) = publish_as_owner(&handle, &bundle).await;
    owner.lookup_prekey(&mailbox).await.unwrap();

    let second = owner.lookup_prekey(&mailbox).await;

    assert_eq!(second, Ok(bundle));
}

#[tokio::test]
async fn two_different_contacts_can_each_look_the_bundle_up() {
    let handle = start_enforcing_listener().await;
    let bundle = vec![0x22u8; 256];
    let (_owner, mailbox) = publish_as_owner(&handle, &bundle).await;
    let mut first_contact = WsRelayClient::connect(handle.addr).await.unwrap();
    let mut second_contact = WsRelayClient::connect(handle.addr).await.unwrap();
    first_contact.lookup_prekey(&mailbox).await.unwrap();

    let fetched = second_contact.lookup_prekey(&mailbox).await;

    assert_eq!(fetched, Ok(bundle));
}

#[tokio::test]
async fn a_republished_bundle_replaces_the_old_one() {
    let handle = start_enforcing_listener().await;
    let (mut owner, mailbox) = publish_as_owner(&handle, &[0x23u8; 256]).await;
    let replacement = vec![0x24u8; 256];
    owner.publish_prekey(&mailbox, &replacement).await.unwrap();

    let fetched = owner.lookup_prekey(&mailbox).await;

    assert_eq!(fetched, Ok(replacement));
}

#[tokio::test]
async fn looking_up_a_mailbox_that_never_published_is_not_found() {
    let handle = start_enforcing_listener().await;
    let (_key, never_published) = fresh_mailbox();
    let mut contact = WsRelayClient::connect(handle.addr).await.unwrap();

    let fetched = contact.lookup_prekey(&never_published).await;

    assert_eq!(fetched, Err(WsClientError::NotFound));
}
