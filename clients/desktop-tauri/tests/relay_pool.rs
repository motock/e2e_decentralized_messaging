//! Several relays used as one: send fails over to the next relay, and receive authenticates on
//! every reachable relay. Runs against real relay listeners.

use std::net::SocketAddr;
use std::time::Duration;

use clients_desktop_tauri::own_mailbox::{authenticate_own_mailbox, own_mailbox_id};
use clients_desktop_tauri::relay_client::{EnvelopeKind, RelayClient, RelayError};
use clients_desktop_tauri::relay_config::{validate_relay_url, RelayConfig};
use clients_desktop_tauri::relay_pool::{connect_own_mailboxes, send_with_failover};
use core_crypto::{generate_identity_key_pair, IdentityKeyPair};
use relay::store::{Mailbox, DEFAULT_MAX_ENVELOPES_PER_RECIPIENT};
use relay::ws::{WsListenerHandle, WsState};

const DIRECT: Option<EnvelopeKind> = Some(EnvelopeKind::Direct);

async fn relay_with_queue_cap(cap: usize) -> WsListenerHandle {
    let mut state = WsState::new_with(Mailbox::new(cap), 60, Duration::from_secs(60));
    state.enforce_mailbox_auth = true;
    relay::ws::start_ws_listener_for_test_with_state(state).await
}

async fn relay() -> WsListenerHandle {
    relay_with_queue_cap(DEFAULT_MAX_ENVELOPES_PER_RECIPIENT).await
}

fn config(addr: SocketAddr) -> RelayConfig {
    validate_relay_url(&format!("ws://{addr}"), false).expect("loopback relay url")
}

/// A loopback address nothing listens on: bound once to reserve a port, then released.
fn unreachable_config() -> RelayConfig {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("local addr");
    drop(listener);
    config(addr)
}

/// What `owner` finds in its own mailbox on the relay at `addr`.
async fn pickup(addr: SocketAddr, owner: &IdentityKeyPair) -> Result<Vec<u8>, RelayError> {
    let mut client = RelayClient::connect(&format!("ws://{addr}"))
        .await
        .expect("connect to relay");
    let mailbox = authenticate_own_mailbox(&mut client, owner)
        .await
        .expect("authenticate");
    client
        .pickup_envelope(&mailbox, DIRECT)
        .await
        .map(|envelope| envelope.bytes)
}

#[tokio::test]
async fn should_deliver_to_the_first_relay_when_it_accepts() {
    let (first, second) = (relay().await, relay().await);
    let recipient = generate_identity_key_pair();
    let relays = [config(first.addr), config(second.addr)];

    send_with_failover(&relays, &own_mailbox_id(&recipient), b"hello", DIRECT)
        .await
        .expect("send");

    assert_eq!(pickup(first.addr, &recipient).await, Ok(b"hello".to_vec()));
}

#[tokio::test]
async fn should_not_copy_the_envelope_to_the_second_relay_when_the_first_accepts() {
    let (first, second) = (relay().await, relay().await);
    let recipient = generate_identity_key_pair();
    let relays = [config(first.addr), config(second.addr)];

    send_with_failover(&relays, &own_mailbox_id(&recipient), b"hello", DIRECT)
        .await
        .expect("send");

    assert_eq!(
        pickup(second.addr, &recipient).await,
        Err(RelayError::NotFound)
    );
}

#[tokio::test]
async fn should_fail_over_to_the_second_relay_when_the_first_is_unreachable() {
    let second = relay().await;
    let recipient = generate_identity_key_pair();
    let relays = [unreachable_config(), config(second.addr)];

    send_with_failover(&relays, &own_mailbox_id(&recipient), b"hello", DIRECT)
        .await
        .expect("send");

    assert_eq!(pickup(second.addr, &recipient).await, Ok(b"hello".to_vec()));
}

#[tokio::test]
async fn should_fail_over_to_the_second_relay_when_the_first_queue_is_full() {
    let (first, second) = (relay_with_queue_cap(1).await, relay().await);
    let recipient = generate_identity_key_pair();
    let mailbox = own_mailbox_id(&recipient);
    let relays = [config(first.addr), config(second.addr)];
    send_with_failover(&relays, &mailbox, b"fills the first queue", DIRECT)
        .await
        .expect("first send");

    send_with_failover(&relays, &mailbox, b"overflow", DIRECT)
        .await
        .expect("second send");

    assert_eq!(
        pickup(second.addr, &recipient).await,
        Ok(b"overflow".to_vec())
    );
}

#[tokio::test]
async fn should_report_unreachable_when_every_relay_is_unreachable() {
    let relays = [unreachable_config(), unreachable_config()];

    let result = send_with_failover(&relays, "recipient", b"hello", DIRECT).await;

    assert!(matches!(result, Err(RelayError::Unreachable(_))));
}

#[tokio::test]
async fn should_report_the_last_relay_error_when_every_queue_is_full() {
    let (first, second) = (relay_with_queue_cap(1).await, relay_with_queue_cap(1).await);
    let recipient = generate_identity_key_pair();
    let mailbox = own_mailbox_id(&recipient);
    let relays = [config(first.addr), config(second.addr)];
    send_with_failover(&relays, &mailbox, b"one", DIRECT)
        .await
        .expect("fills first");
    send_with_failover(&relays, &mailbox, b"two", DIRECT)
        .await
        .expect("fills second");

    let result = send_with_failover(&relays, &mailbox, b"three", DIRECT).await;

    assert_eq!(result, Err(RelayError::QueueFull));
}

#[tokio::test]
async fn should_refuse_to_send_with_no_relays() {
    let result = send_with_failover(&[], "recipient", b"hello", DIRECT).await;

    assert!(matches!(result, Err(RelayError::Unreachable(_))));
}

#[tokio::test]
async fn should_authenticate_on_every_reachable_relay() {
    let (first, second) = (relay().await, relay().await);
    let identity = generate_identity_key_pair();

    let mailboxes = connect_own_mailboxes(&[config(first.addr), config(second.addr)], &identity)
        .await
        .expect("connect");

    assert_eq!(mailboxes.len(), 2);
}

#[tokio::test]
async fn should_return_this_devices_own_mailbox_id() {
    let only = relay().await;
    let identity = generate_identity_key_pair();

    let mailboxes = connect_own_mailboxes(&[config(only.addr)], &identity)
        .await
        .expect("connect");

    assert_eq!(mailboxes[0].mailbox_id, own_mailbox_id(&identity));
}

#[tokio::test]
async fn should_pick_up_mail_left_on_the_second_relay() {
    let (first, second) = (relay().await, relay().await);
    let identity = generate_identity_key_pair();
    send_with_failover(
        &[config(second.addr)],
        &own_mailbox_id(&identity),
        b"on second",
        DIRECT,
    )
    .await
    .expect("send");

    let mut mailboxes =
        connect_own_mailboxes(&[config(first.addr), config(second.addr)], &identity)
            .await
            .expect("connect");
    let mailbox_id = mailboxes[1].mailbox_id.clone();
    let picked = mailboxes[1]
        .client
        .pickup_envelope(&mailbox_id, DIRECT)
        .await;

    assert_eq!(
        picked.map(|envelope| envelope.bytes),
        Ok(b"on second".to_vec())
    );
}

#[tokio::test]
async fn should_skip_an_unreachable_relay_when_another_is_reachable() {
    let second = relay().await;
    let identity = generate_identity_key_pair();

    let mailboxes = connect_own_mailboxes(&[unreachable_config(), config(second.addr)], &identity)
        .await
        .expect("connect");

    assert_eq!(mailboxes.len(), 1);
}

#[tokio::test]
async fn should_report_unreachable_when_no_relay_can_be_reached_for_receive() {
    let identity = generate_identity_key_pair();

    let result = connect_own_mailboxes(&[unreachable_config()], &identity).await;

    assert!(matches!(
        result.map(|m| m.len()),
        Err(RelayError::Unreachable(_))
    ));
}

#[tokio::test]
async fn should_refuse_to_receive_with_no_relays() {
    let identity = generate_identity_key_pair();

    let result = connect_own_mailboxes(&[], &identity).await;

    assert!(matches!(
        result.map(|m| m.len()),
        Err(RelayError::Unreachable(_))
    ));
}
