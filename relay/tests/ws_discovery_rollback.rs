//! WebSocket `publish_discovery` rollback guard (RELAY-AUTH-15).
//!
//! Once a verified device list is stored for an account's bare mailbox, a publish may only
//! replace it with a verified list for the same account whose version is greater than or
//! equal to the stored one. A refused publish leaves the stored blob untouched, so a stale
//! client cannot re-bind a device that the newer list removed.
//!
//! These tests drive the public wire protocol only.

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

async fn lookup_discovery(stream: &mut Ws, recipient_id: &str) -> Value {
    ws_round_trip(
        stream,
        json!({"op": "lookup_discovery", "recipient_id": recipient_id}),
    )
    .await
}

/// A primary-signed device list at `version`. Device 0 is the primary; `devices` are the
/// further entries, each `(device_id, identity)`.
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
    entries.extend(devices.iter().map(|(device_id, identity)| DeviceListEntry {
        device_id: *device_id,
        identity_key: key_bytes(identity),
        prekey_bundle: vec![1],
    }));
    SignedDeviceList::sign(primary, version, entries)
        .expect("device list must sign")
        .to_bytes()
}

/// Opens a connection and authenticates it as the bare account mailbox of `primary`.
async fn connect_as_primary(addr: std::net::SocketAddr, primary: &IdentityKeyPair) -> (Ws, String) {
    let mut stream = ws_connect(addr).await;
    let account = ws::b64_encode(&key_bytes(primary));
    let resp = authenticate(&mut stream, &account, primary).await;
    assert_eq!(resp, json!({"ok": true}), "primary must authenticate");
    (stream, account)
}

// ── accepted publishes ──

#[tokio::test]
async fn should_accept_newer_device_list() {
    let handle = ws::start_ws_listener_for_test(60).await;
    let primary = identity();
    let (mut stream, account) = connect_as_primary(handle.addr, &primary).await;

    let v1 = publish_discovery(&mut stream, &account, &signed_list(&primary, 1, &[])).await;
    let v2 = publish_discovery(&mut stream, &account, &signed_list(&primary, 2, &[])).await;

    assert_eq!(v1, json!({"ok": true}));
    assert_eq!(v2, json!({"ok": true}));
}

#[tokio::test]
async fn should_accept_same_version_republish() {
    let handle = ws::start_ws_listener_for_test(60).await;
    let primary = identity();
    let (mut stream, account) = connect_as_primary(handle.addr, &primary).await;
    let v2 = signed_list(&primary, 2, &[]);

    let first = publish_discovery(&mut stream, &account, &v2).await;
    let second = publish_discovery(&mut stream, &account, &v2).await;

    assert_eq!(first, json!({"ok": true}));
    assert_eq!(
        second,
        json!({"ok": true}),
        "equal version must refresh the TTL"
    );
}

#[tokio::test]
async fn should_accept_arbitrary_bytes_when_nothing_verified_is_stored() {
    let handle = ws::start_ws_listener_for_test(60).await;
    let primary = identity();
    let (mut stream, account) = connect_as_primary(handle.addr, &primary).await;

    let first = publish_discovery(&mut stream, &account, b"opaque").await;
    let second = publish_discovery(&mut stream, &account, b"opaque-2").await;

    assert_eq!(first, json!({"ok": true}));
    assert_eq!(second, json!({"ok": true}));
}

#[tokio::test]
async fn should_accept_first_device_list_over_arbitrary_bytes() {
    let handle = ws::start_ws_listener_for_test(60).await;
    let primary = identity();
    let (mut stream, account) = connect_as_primary(handle.addr, &primary).await;

    let opaque = publish_discovery(&mut stream, &account, b"opaque").await;
    let v1 = publish_discovery(&mut stream, &account, &signed_list(&primary, 1, &[])).await;

    assert_eq!(opaque, json!({"ok": true}));
    assert_eq!(v1, json!({"ok": true}));
}

// ── refused publishes ──

#[tokio::test]
async fn should_refuse_older_device_list() {
    let handle = ws::start_ws_listener_for_test(60).await;
    let primary = identity();
    let (mut stream, account) = connect_as_primary(handle.addr, &primary).await;

    let v2 = publish_discovery(&mut stream, &account, &signed_list(&primary, 2, &[])).await;
    let v1 = publish_discovery(&mut stream, &account, &signed_list(&primary, 1, &[])).await;

    assert_eq!(v2, json!({"ok": true}));
    assert_eq!(v1, json!({"ok": false, "error": "StaleDeviceList"}));
}

#[tokio::test]
async fn should_keep_stored_list_when_older_one_is_refused() {
    let handle = ws::start_ws_listener_for_test(60).await;
    let primary = identity();
    let (mut stream, account) = connect_as_primary(handle.addr, &primary).await;
    let v2 = signed_list(&primary, 2, &[]);

    publish_discovery(&mut stream, &account, &v2).await;
    publish_discovery(&mut stream, &account, &signed_list(&primary, 1, &[])).await;
    let stored = lookup_discovery(&mut stream, &account).await;

    assert_eq!(stored["ok"], true);
    assert_eq!(
        ws::b64_decode(stored["bundle"].as_str().expect("bundle field")).unwrap(),
        v2
    );
}

#[tokio::test]
async fn should_refuse_replacing_verified_list_with_arbitrary_bytes() {
    let handle = ws::start_ws_listener_for_test(60).await;
    let primary = identity();
    let (mut stream, account) = connect_as_primary(handle.addr, &primary).await;
    let v1 = signed_list(&primary, 1, &[]);

    publish_discovery(&mut stream, &account, &v1).await;
    let refused = publish_discovery(&mut stream, &account, b"not a list").await;
    let stored = lookup_discovery(&mut stream, &account).await;

    assert_eq!(refused, json!({"ok": false, "error": "InvalidDeviceList"}));
    assert_eq!(
        ws::b64_decode(stored["bundle"].as_str().expect("bundle field")).unwrap(),
        v1
    );
}

#[tokio::test]
async fn should_refuse_replacing_verified_list_with_list_signed_by_another_key() {
    let handle = ws::start_ws_listener_for_test(60).await;
    let primary = identity();
    let attacker = identity();
    let (mut stream, account) = connect_as_primary(handle.addr, &primary).await;

    publish_discovery(&mut stream, &account, &signed_list(&primary, 1, &[])).await;
    let refused = publish_discovery(&mut stream, &account, &signed_list(&attacker, 2, &[])).await;

    assert_eq!(refused, json!({"ok": false, "error": "InvalidDeviceList"}));
}

#[tokio::test]
async fn should_not_let_a_rolled_back_list_readmit_a_removed_device() {
    let handle = ws::start_ws_listener_for_test(60).await;
    let primary = identity();
    let device = identity();
    let (mut stream, account) = connect_as_primary(handle.addr, &primary).await;

    publish_discovery(
        &mut stream,
        &account,
        &signed_list(&primary, 1, &[(1, &device)]),
    )
    .await;
    publish_discovery(&mut stream, &account, &signed_list(&primary, 2, &[])).await;
    let rollback = publish_discovery(
        &mut stream,
        &account,
        &signed_list(&primary, 1, &[(1, &device)]),
    )
    .await;
    assert_eq!(rollback, json!({"ok": false, "error": "StaleDeviceList"}));

    let mut device_stream = ws_connect(handle.addr).await;
    let device_id = format!("{account}:1");
    let resp = authenticate(&mut device_stream, &device_id, &device).await;

    assert_eq!(resp, json!({"ok": false, "error": "Unauthorized"}));
}
