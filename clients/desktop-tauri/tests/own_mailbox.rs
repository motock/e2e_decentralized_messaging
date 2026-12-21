//! RELAY-AUTH-11B: the desktop receives from its own authenticated mailbox, not the peer's.
//!
//! Public interface these tests pin:
//! - `own_mailbox::own_mailbox_id(&IdentityKeyPair) -> String`
//! - `own_mailbox::authenticate_own_mailbox(&mut RelayClient, &IdentityKeyPair) -> Result<String, RelayError>`
//! Runs against a real relay with owner-only ops gated on authentication.

use std::net::SocketAddr;
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use clients_desktop_tauri::own_mailbox::{authenticate_own_mailbox, own_mailbox_id};
use clients_desktop_tauri::relay_client::{EnvelopeKind, RelayClient, RelayError};
use core_crypto::{generate_identity_key_pair, IdentityKeyPair};
use relay::store::{Mailbox, DEFAULT_MAX_ENVELOPES_PER_RECIPIENT};
use relay::ws::{WsListenerHandle, WsState};

const STEP: Duration = Duration::from_secs(120);

async fn connect(addr: SocketAddr) -> RelayClient {
    RelayClient::connect(&format!("ws://{addr}"))
        .await
        .expect("connect to relay")
}

/// A real listener with owner-only ops gated on authentication.
async fn enforcing_relay() -> WsListenerHandle {
    let mut state = WsState::new_with(
        Mailbox::new(DEFAULT_MAX_ENVELOPES_PER_RECIPIENT),
        60,
        Duration::from_secs(60),
    );
    state.enforce_mailbox_auth = true;
    relay::ws::start_ws_listener_for_test_with_state(state).await
}

#[test]
fn should_derive_44_char_base64_id_of_the_33_byte_identity_key() {
    let k = generate_identity_key_pair();

    let id = own_mailbox_id(&k);

    assert_eq!(id, B64.encode(k.identity_key().serialize()));
    assert_eq!(id.len(), 44);
}

#[test]
fn should_derive_different_ids_for_different_identities() {
    let a = generate_identity_key_pair();
    let b = generate_identity_key_pair();

    assert_ne!(own_mailbox_id(&a), own_mailbox_id(&b));
}

#[tokio::test]
async fn should_authenticate_and_return_own_mailbox_id() {
    let relay = enforcing_relay().await;
    let mut client = connect(relay.addr).await;
    let k = generate_identity_key_pair();

    let returned = tokio::time::timeout(STEP, authenticate_own_mailbox(&mut client, &k))
        .await
        .unwrap();

    assert_eq!(returned, Ok(own_mailbox_id(&k)));
}

#[tokio::test]
async fn should_pick_up_an_envelope_sent_to_own_mailbox() {
    let relay = enforcing_relay().await;
    let mut device = connect(relay.addr).await;
    let mut sender = connect(relay.addr).await;
    let k = generate_identity_key_pair();
    let own_id = own_mailbox_id(&k);
    tokio::time::timeout(
        STEP,
        sender.send_envelope(&own_id, b"ciphertext", Some(EnvelopeKind::Direct)),
    )
    .await
    .unwrap()
    .unwrap();

    let id = tokio::time::timeout(STEP, authenticate_own_mailbox(&mut device, &k))
        .await
        .unwrap()
        .unwrap();
    let got = device
        .pickup_envelope(&id, Some(EnvelopeKind::Direct))
        .await
        .unwrap();

    assert_eq!(got.bytes, b"ciphertext");
}

#[tokio::test]
async fn should_leave_the_peers_mailbox_untouched() {
    let relay = enforcing_relay().await;
    let mut sender = connect(relay.addr).await;
    let mut device = connect(relay.addr).await;
    let mut peer = connect(relay.addr).await;
    let device_key = generate_identity_key_pair();
    let peer_key = generate_identity_key_pair();
    let peer_id = own_mailbox_id(&peer_key);
    tokio::time::timeout(
        STEP,
        sender.send_envelope(&peer_id, b"for-peer", Some(EnvelopeKind::Direct)),
    )
    .await
    .unwrap()
    .unwrap();

    let own_id = tokio::time::timeout(STEP, authenticate_own_mailbox(&mut device, &device_key))
        .await
        .unwrap()
        .unwrap();
    let drained = device
        .pickup_envelope(&own_id, Some(EnvelopeKind::Direct))
        .await;
    assert!(
        matches!(drained, Err(RelayError::NotFound)),
        "got {drained:?}"
    );

    tokio::time::timeout(STEP, peer.authenticate(&peer_id, &peer_key))
        .await
        .unwrap()
        .unwrap();
    let got = peer
        .pickup_envelope(&peer_id, Some(EnvelopeKind::Direct))
        .await
        .unwrap();
    assert_eq!(got.bytes, b"for-peer");
}

#[tokio::test]
async fn should_be_refused_when_picking_up_from_the_peers_mailbox() {
    let relay = enforcing_relay().await;
    let mut device = connect(relay.addr).await;
    let device_key: IdentityKeyPair = generate_identity_key_pair();
    let peer_id = own_mailbox_id(&generate_identity_key_pair());
    tokio::time::timeout(STEP, authenticate_own_mailbox(&mut device, &device_key))
        .await
        .unwrap()
        .unwrap();

    let result = device
        .pickup_envelope(&peer_id, Some(EnvelopeKind::Direct))
        .await;

    assert_eq!(result, Err(RelayError::Unauthorized));
}
