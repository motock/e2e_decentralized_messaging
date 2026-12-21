//! `WsRelayClient::authenticate` against the relay's `authenticate` op (RELAY-AUTH-4).
//!
//! The client drives the public wire protocol end to end: it fetches a challenge, signs it
//! with an owner key and sends `authenticate`. These tests exercise the client's behaviour
//! through the public API only.

use std::time::Duration;

use libsignal_protocol::IdentityKeyPair;
use protocol::device_list::derive_link_key;
use rand::TryRngCore;
use relay::store::{Mailbox, DEFAULT_MAX_ENVELOPES_PER_RECIPIENT};
use relay::ws::{self, WsClientError, WsRelayClient, WsState};

fn identity() -> IdentityKeyPair {
    IdentityKeyPair::generate(&mut rand::rngs::OsRng.unwrap_err())
}

fn key_bytes(pair: &IdentityKeyPair) -> Vec<u8> {
    pair.identity_key().serialize().into_vec()
}

/// A listener with enforcement on, built from an explicit state.
async fn start_enforced() -> ws::WsListenerHandle {
    let mut state = WsState::new_with(
        Mailbox::new(DEFAULT_MAX_ENVELOPES_PER_RECIPIENT),
        60,
        Duration::from_secs(60),
    );
    state.enforce_mailbox_auth = true;
    ws::start_ws_listener_for_test_with_state(state).await
}

async fn connect(addr: std::net::SocketAddr) -> WsRelayClient {
    WsRelayClient::connect(addr)
        .await
        .expect("connect must succeed")
}

#[tokio::test]
async fn should_authenticate_own_bare_mailbox() {
    let handle = ws::start_ws_listener_for_test(60).await;
    let mut client = connect(handle.addr).await;
    let owner = identity();
    let recipient = ws::b64_encode(&key_bytes(&owner));

    let result = client.authenticate(&recipient, &owner).await;

    assert_eq!(result, Ok(()));
}

#[tokio::test]
async fn should_return_unauthorized_for_someone_elses_bare_mailbox() {
    let handle = ws::start_ws_listener_for_test(60).await;
    let mut client = connect(handle.addr).await;
    let owner = identity();
    let other = identity();
    let recipient = ws::b64_encode(&key_bytes(&other));

    let result = client.authenticate(&recipient, &owner).await;

    assert_eq!(result, Err(WsClientError::Relay("Unauthorized".into())));
}

#[tokio::test]
async fn should_authenticate_two_mailboxes_on_one_connection() {
    let handle = ws::start_ws_listener_for_test(60).await;
    let mut client = connect(handle.addr).await;
    let owner = identity();
    let bare = ws::b64_encode(&key_bytes(&owner));
    let link = derive_link_key(&key_bytes(&owner)).unwrap();

    let first = client.authenticate(&bare, &owner).await;
    let second = client.authenticate(&link, &owner).await;

    assert_eq!(first, Ok(()));
    assert_eq!(second, Ok(()));
}

#[tokio::test]
async fn should_fail_closed_when_authenticate_follows_close() {
    let handle = ws::start_ws_listener_for_test(60).await;
    let mut client = connect(handle.addr).await;
    let owner = identity();
    let recipient = ws::b64_encode(&key_bytes(&owner));
    client.close().await;

    let result = client.authenticate(&recipient, &owner).await;

    assert_eq!(result, Err(WsClientError::ConnectionUnavailable));
}

#[tokio::test]
async fn should_refuse_pickup_before_authenticate_when_enforced() {
    let handle = start_enforced().await;
    let mut client = connect(handle.addr).await;
    let owner = identity();
    let recipient = ws::b64_encode(&key_bytes(&owner));

    let result = client.pickup_envelope(&recipient).await;

    assert_eq!(result, Err(WsClientError::Relay("Unauthorized".into())));
}

#[tokio::test]
async fn should_serve_pickup_after_authenticate_when_enforced() {
    let handle = start_enforced().await;
    let mut client = connect(handle.addr).await;
    let owner = identity();
    let recipient = ws::b64_encode(&key_bytes(&owner));
    client
        .authenticate(&recipient, &owner)
        .await
        .expect("authenticate must succeed");

    let result = client.pickup_envelope(&recipient).await;

    assert_eq!(result, Err(WsClientError::NotFound));
}
