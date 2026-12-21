//! Wire-level re-check of a linked device's mailbox binding on every owner-only op
//! (RELAY-AUTH-14).
//!
//! A linked device (`account:N`) authenticates once, but each owner-only op is served only
//! while the account's stored, primary-signed device list still names its key as device
//! `N`. Removing it, replacing its key, or letting the list lapse refuses the next op on the
//! same connection; relisting it restores service without a new `authenticate`.
//!
//! These drive the public wire protocol only, on the default (enforcing) listener.

use futures::{SinkExt, StreamExt};
use libsignal_protocol::IdentityKeyPair;
use protocol::device_list::{DeviceListEntry, SignedDeviceList};
use protocol::relay_auth::sign_relay_auth;
use rand::TryRngCore;
use relay::ws;
use serde_json::{json, Value};
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::Message;

// ── helpers (mirror relay/tests/ws_authenticate.rs; test files cannot import each other) ──

type Ws =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

async fn ws_connect(addr: std::net::SocketAddr) -> Ws {
    let (stream, _response) = connect_async(format!("ws://{addr}"))
        .await
        .expect("ws connect must succeed");
    stream
}

/// Send a JSON request and return the JSON response.
async fn ws_round_trip(stream: &mut Ws, req: Value) -> Value {
    stream
        .send(Message::Text(req.to_string().into()))
        .await
        .expect("send must succeed");
    loop {
        match stream.next().await {
            Some(Ok(Message::Text(text))) => {
                return serde_json::from_str(&text).expect("response must be valid JSON")
            }
            Some(Ok(_)) => continue,
            Some(Err(e)) => panic!("ws error: {e}"),
            None => panic!("ws stream closed before response"),
        }
    }
}

/// Request a PoW challenge, solve it, and return `(challenge_id, pow_solution)`.
async fn solve_challenge(stream: &mut Ws, recipient_id: &str) -> (String, String) {
    let resp = ws_round_trip(
        stream,
        json!({"op": "challenge", "recipient_id": recipient_id}),
    )
    .await;
    assert_eq!(resp["ok"], true, "challenge request must succeed");
    let challenge_id = resp["challenge_id"]
        .as_str()
        .expect("challenge_id field")
        .to_string();

    // Wire format: context_len(2 BE) || context || nonce(16) || difficulty(4 BE)
    let wire = ws::b64_decode(resp["challenge"].as_str().expect("challenge field"))
        .expect("challenge wire decode");
    let context_len = u16::from_be_bytes([wire[0], wire[1]]) as usize;
    let nonce = &wire[2 + context_len..2 + context_len + 16];
    let d = 2 + context_len + 16;
    let difficulty = u32::from_be_bytes([wire[d], wire[d + 1], wire[d + 2], wire[d + 3]]);

    let mut preimage = Vec::new();
    preimage.extend_from_slice(&wire[2..2 + context_len]);
    preimage.extend_from_slice(nonce);

    let mut counter: u64 = 0;
    let solution = loop {
        let suffix = counter.to_le_bytes();
        if check_pow(&preimage, &suffix, difficulty) {
            break suffix.to_vec();
        }
        counter += 1;
        if counter > (1u64 << 32) {
            panic!("pow solve exceeded iteration limit");
        }
    };

    (challenge_id, ws::b64_encode(&solution))
}

/// Check if a PoW solution meets the difficulty (mirrors pow::meets_difficulty).
fn check_pow(preimage: &[u8], suffix: &[u8], difficulty: u32) -> bool {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(preimage);
    hasher.update(suffix);
    let digest = hasher.finalize();

    let full_bytes = (difficulty / 8) as usize;
    if digest.len() < full_bytes || digest[..full_bytes].iter().any(|b| *b != 0) {
        return false;
    }
    let extra_bits = difficulty % 8;
    if extra_bits == 0 {
        return true;
    }
    let mask = 0xFFu8 << (8 - extra_bits);
    (digest[full_bytes] & mask) == 0
}

fn identity() -> IdentityKeyPair {
    IdentityKeyPair::generate(&mut rand::rngs::OsRng.unwrap_err())
}

fn key_bytes(pair: &IdentityKeyPair) -> Vec<u8> {
    pair.identity_key().serialize().into_vec()
}

/// Request a challenge for `recipient_id`; returns its id and the 16 nonce bytes as they
/// appear on the wire.
async fn request_challenge(stream: &mut Ws, recipient_id: &str) -> (String, Vec<u8>) {
    let resp = ws_round_trip(
        stream,
        json!({"op": "challenge", "recipient_id": recipient_id}),
    )
    .await;
    assert_eq!(resp["ok"], true, "challenge request must succeed");
    let challenge_id = resp["challenge_id"]
        .as_str()
        .expect("challenge_id field")
        .to_string();
    let wire = ws::b64_decode(resp["challenge"].as_str().expect("challenge field"))
        .expect("challenge wire decode");
    let context_len = u16::from_be_bytes([wire[0], wire[1]]) as usize;
    (
        challenge_id,
        wire[2 + context_len..2 + context_len + 16].to_vec(),
    )
}

/// Base64 of the relay-auth signature by `signer` over `signed_recipient` and `nonce`.
fn sign_b64(signer: &IdentityKeyPair, signed_recipient: &str, nonce: &[u8]) -> String {
    ws::b64_encode(&sign_relay_auth(signer, signed_recipient, nonce).expect("sign must succeed"))
}

/// Fetch a fresh challenge for `recipient_id`, then send `authenticate` with the given
/// owner key, signer and signed recipient.
async fn authenticate_with(
    stream: &mut Ws,
    recipient_id: &str,
    owner_key: &[u8],
    signer: &IdentityKeyPair,
    signed_recipient: &str,
) -> Value {
    let (challenge_id, nonce) = request_challenge(stream, recipient_id).await;
    let body = json!({
        "op": "authenticate",
        "recipient_id": recipient_id,
        "challenge_id": challenge_id,
        "owner_key": ws::b64_encode(owner_key),
        "signature": sign_b64(signer, signed_recipient, &nonce),
    });
    ws_round_trip(stream, body).await
}

/// A well-formed `authenticate` for `recipient_id` by `owner` over the same id.
async fn authenticate(stream: &mut Ws, recipient_id: &str, owner: &IdentityKeyPair) -> Value {
    authenticate_with(stream, recipient_id, &key_bytes(owner), owner, recipient_id).await
}

async fn pickup_envelope(stream: &mut Ws, recipient_id: &str) -> Value {
    ws_round_trip(
        stream,
        json!({"op": "pickup_envelope", "recipient_id": recipient_id}),
    )
    .await
}

async fn publish_discovery(stream: &mut Ws, recipient_id: &str, blob: &[u8]) -> Value {
    let (challenge_id, pow_solution) = solve_challenge(stream, recipient_id).await;
    ws_round_trip(
        stream,
        json!({
            "op": "publish_discovery",
            "recipient_id": recipient_id,
            "discovery": ws::b64_encode(blob),
            "challenge_id": challenge_id,
            "pow_solution": pow_solution,
        }),
    )
    .await
}

async fn publish_prekey(stream: &mut Ws, recipient_id: &str) -> Value {
    let (challenge_id, pow_solution) = solve_challenge(stream, recipient_id).await;
    ws_round_trip(
        stream,
        json!({
            "op": "publish_prekey",
            "recipient_id": recipient_id,
            "bundle": ws::b64_encode(b"prekey-bundle"),
            "challenge_id": challenge_id,
            "pow_solution": pow_solution,
        }),
    )
    .await
}

/// A primary-signed device list for `primary` at `version`: the primary's own entry (device
/// `0`) followed by one entry per `devices` item, under its given device id.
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

/// The primary's connection (A), which owns the account, and the linked device's
/// connection (B), authenticated for `account:1`.
struct Arranged {
    account: String,
    device_id: String,
    primary: IdentityKeyPair,
    device: IdentityKeyPair,
    a: Ws,
    b: Ws,
}

/// Primary authenticates and publishes version 1 listing `device` as device 1; the device
/// authenticates for `account:1` on its own connection.
async fn arrange(addr: std::net::SocketAddr) -> Arranged {
    let primary = identity();
    let device = identity();
    let account = ws::b64_encode(&key_bytes(&primary));

    let mut a = ws_connect(addr).await;
    assert_eq!(
        authenticate(&mut a, &account, &primary).await,
        json!({"ok": true})
    );
    let list = signed_list(&primary, 1, &[(1, &device)]);
    assert_eq!(
        publish_discovery(&mut a, &account, &list).await,
        json!({"ok": true})
    );

    let mut b = ws_connect(addr).await;
    let device_id = format!("{account}:1");
    assert_eq!(
        authenticate(&mut b, &device_id, &device).await,
        json!({"ok": true})
    );

    Arranged {
        account,
        device_id,
        primary,
        device,
        a,
        b,
    }
}

/// Publishes a list for `account` on the primary's connection `a`.
async fn publish_list(
    a: &mut Ws,
    account: &str,
    primary: &IdentityKeyPair,
    version: u64,
    devices: &[(u32, &IdentityKeyPair)],
) {
    let list = signed_list(primary, version, devices);
    assert_eq!(
        publish_discovery(a, account, &list).await,
        json!({"ok": true})
    );
}

// ── the linked device is served while the list names it ──

#[tokio::test]
async fn should_serve_linked_device_while_it_is_listed() {
    let handle = ws::start_ws_listener_for_test(60).await;
    let mut fx = arrange(handle.addr).await;

    let resp = pickup_envelope(&mut fx.b, &fx.device_id).await;

    assert_eq!(resp, json!({"ok": false, "error": "NotFound"}));
}

// ── removal from the list refuses the next op on the same connection ──

#[tokio::test]
async fn should_refuse_pickup_after_device_is_removed_from_list() {
    let handle = ws::start_ws_listener_for_test(60).await;
    let mut fx = arrange(handle.addr).await;
    publish_list(&mut fx.a, &fx.account, &fx.primary, 2, &[]).await;

    let resp = pickup_envelope(&mut fx.b, &fx.device_id).await;

    assert_eq!(resp, json!({"ok": false, "error": "Unauthorized"}));
}

#[tokio::test]
async fn should_refuse_publish_prekey_after_device_is_removed_from_list() {
    let handle = ws::start_ws_listener_for_test(60).await;
    let mut fx = arrange(handle.addr).await;
    publish_list(&mut fx.a, &fx.account, &fx.primary, 2, &[]).await;

    let resp = publish_prekey(&mut fx.b, &fx.device_id).await;

    assert_eq!(resp, json!({"ok": false, "error": "Unauthorized"}));
}

// ── a replaced key refuses the op even though the device number is still listed ──

#[tokio::test]
async fn should_refuse_pickup_after_device_key_is_replaced_in_list() {
    let handle = ws::start_ws_listener_for_test(60).await;
    let mut fx = arrange(handle.addr).await;
    let replacement = identity();
    publish_list(&mut fx.a, &fx.account, &fx.primary, 2, &[(1, &replacement)]).await;

    let resp = pickup_envelope(&mut fx.b, &fx.device_id).await;

    assert_eq!(resp, json!({"ok": false, "error": "Unauthorized"}));
}

// ── an update that keeps the device listed keeps it served ──

#[tokio::test]
async fn should_keep_serving_linked_device_still_listed_after_list_update() {
    let handle = ws::start_ws_listener_for_test(60).await;
    let mut fx = arrange(handle.addr).await;
    let other = identity();
    publish_list(
        &mut fx.a,
        &fx.account,
        &fx.primary,
        2,
        &[(1, &fx.device), (2, &other)],
    )
    .await;

    let resp = pickup_envelope(&mut fx.b, &fx.device_id).await;

    assert_eq!(resp, json!({"ok": false, "error": "NotFound"}));
}

// ── relisting restores service on the same connection, without a new authenticate ──

#[tokio::test]
async fn should_resume_serving_when_device_is_listed_again() {
    let handle = ws::start_ws_listener_for_test(60).await;
    let mut fx = arrange(handle.addr).await;
    publish_list(&mut fx.a, &fx.account, &fx.primary, 2, &[]).await;
    let refused = pickup_envelope(&mut fx.b, &fx.device_id).await;
    assert_eq!(refused, json!({"ok": false, "error": "Unauthorized"}));
    publish_list(&mut fx.a, &fx.account, &fx.primary, 3, &[(1, &fx.device)]).await;

    let resp = pickup_envelope(&mut fx.b, &fx.device_id).await;

    assert_eq!(resp, json!({"ok": false, "error": "NotFound"}));
}

// ── bare mailboxes are fixed by their id and do not depend on the list ──

#[tokio::test]
async fn should_keep_serving_bare_mailbox_after_its_list_changes() {
    let handle = ws::start_ws_listener_for_test(60).await;
    let mut fx = arrange(handle.addr).await;
    publish_list(&mut fx.a, &fx.account, &fx.primary, 2, &[]).await;
    let account = fx.account.clone();

    let resp = pickup_envelope(&mut fx.a, &account).await;

    assert_eq!(resp, json!({"ok": false, "error": "NotFound"}));
}
