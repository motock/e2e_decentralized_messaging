//! Mailbox-auth enforcement is on by default (RELAY-AUTH-12).
//!
//! These tests use the DEFAULT listener, `start_ws_listener_for_test`, with no state
//! override: no test in this file sets `enforce_mailbox_auth`. The owner-only ops must be
//! refused with `Unauthorized` unless the connection authenticated for that exact
//! recipient id, and a connection's authorisation never carries over to another one.
//!
//! These tests drive the public wire protocol only.

use futures::{SinkExt, StreamExt};
use libsignal_protocol::IdentityKeyPair;
use protocol::relay_auth::sign_relay_auth;
use rand::TryRngCore;
use relay::store::{Mailbox, DEFAULT_MAX_ENVELOPES_PER_RECIPIENT};
use relay::ws::{self, WsState};
use serde_json::{json, Value};
use std::time::Duration;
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

/// A fresh owner key and its bare mailbox id (the base64 of the serialized identity key).
fn fresh_owner() -> (IdentityKeyPair, String) {
    let key = IdentityKeyPair::generate(&mut rand::rngs::OsRng.unwrap_err());
    let id = ws::b64_encode(&key.identity_key().serialize());
    (key, id)
}

/// Request a challenge for `recipient_id`; returns its id and the 16 nonce bytes.
async fn request_challenge(stream: &mut Ws, recipient_id: &str) -> (String, Vec<u8>) {
    let resp = ws_round_trip(
        stream,
        json!({"op": "challenge", "recipient_id": recipient_id}),
    )
    .await;
    assert_eq!(resp["ok"], true, "challenge request must succeed: {resp}");
    let challenge_id = resp["challenge_id"]
        .as_str()
        .expect("challenge_id field")
        .to_string();
    // Wire format: context_len(2 BE) || context || nonce(16) || difficulty(4 BE)
    let wire = ws::b64_decode(resp["challenge"].as_str().expect("challenge field"))
        .expect("challenge wire decode");
    let context_len = u16::from_be_bytes([wire[0], wire[1]]) as usize;
    (
        challenge_id,
        wire[2 + context_len..2 + context_len + 16].to_vec(),
    )
}

/// Fetch a challenge and authenticate this connection as the owner of `recipient_id`.
async fn authenticate(stream: &mut Ws, recipient_id: &str, owner: &IdentityKeyPair) -> Value {
    let (challenge_id, nonce) = request_challenge(stream, recipient_id).await;
    let signature = sign_relay_auth(owner, recipient_id, &nonce).expect("sign must succeed");
    ws_round_trip(
        stream,
        json!({
            "op": "authenticate",
            "recipient_id": recipient_id,
            "challenge_id": challenge_id,
            "owner_key": ws::b64_encode(&owner.identity_key().serialize()),
            "signature": ws::b64_encode(&signature),
        }),
    )
    .await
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

/// Request a PoW challenge for `recipient_id`, solve it, and return `(challenge_id, solution)`.
async fn solve_challenge(stream: &mut Ws, recipient_id: &str) -> (String, String) {
    let resp = ws_round_trip(
        stream,
        json!({"op": "challenge", "recipient_id": recipient_id}),
    )
    .await;
    assert_eq!(resp["ok"], true, "challenge request must succeed: {resp}");
    let challenge_id = resp["challenge_id"]
        .as_str()
        .expect("challenge_id field")
        .to_string();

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

async fn pickup_envelope(stream: &mut Ws, recipient_id: &str) -> Value {
    ws_round_trip(
        stream,
        json!({"op": "pickup_envelope", "recipient_id": recipient_id}),
    )
    .await
}

// ── default enforcement, over the wire ──

#[tokio::test]
async fn should_refuse_pickup_without_authenticate_by_default() {
    let handle = ws::start_ws_listener_for_test(60).await;
    let mut stream = ws_connect(handle.addr).await;
    let (_owner, id) = fresh_owner();

    let resp = pickup_envelope(&mut stream, &id).await;

    assert_eq!(resp, json!({"ok": false, "error": "Unauthorized"}));
}

#[tokio::test]
async fn should_refuse_publish_prekey_without_authenticate_by_default() {
    let handle = ws::start_ws_listener_for_test(60).await;
    let mut stream = ws_connect(handle.addr).await;
    let (_owner, id) = fresh_owner();

    let resp = ws_round_trip(
        &mut stream,
        json!({
            "op": "publish_prekey",
            "recipient_id": id,
            "bundle": ws::b64_encode(b"bundle"),
            "challenge_id": "00",
            "pow_solution": ws::b64_encode(b"x"),
        }),
    )
    .await;

    assert_eq!(resp, json!({"ok": false, "error": "Unauthorized"}));
}

#[tokio::test]
async fn should_refuse_publish_discovery_without_authenticate_by_default() {
    let handle = ws::start_ws_listener_for_test(60).await;
    let mut stream = ws_connect(handle.addr).await;
    let (_owner, id) = fresh_owner();

    let resp = ws_round_trip(
        &mut stream,
        json!({
            "op": "publish_discovery",
            "recipient_id": id,
            "discovery": ws::b64_encode(b"discovery"),
            "challenge_id": "00",
            "pow_solution": ws::b64_encode(b"x"),
        }),
    )
    .await;

    assert_eq!(resp, json!({"ok": false, "error": "Unauthorized"}));
}

#[tokio::test]
async fn should_allow_pickup_after_authenticate() {
    let handle = ws::start_ws_listener_for_test(60).await;
    let mut stream = ws_connect(handle.addr).await;
    let (owner, id) = fresh_owner();
    let auth = authenticate(&mut stream, &id, &owner).await;
    assert_eq!(auth, json!({"ok": true}), "authenticate must succeed");

    let resp = pickup_envelope(&mut stream, &id).await;

    assert_eq!(resp, json!({"ok": false, "error": "NotFound"}));
}

#[tokio::test]
async fn should_not_carry_authorisation_to_a_new_connection() {
    let handle = ws::start_ws_listener_for_test(60).await;
    let (owner, id) = fresh_owner();

    let mut first = ws_connect(handle.addr).await;
    let auth = authenticate(&mut first, &id, &owner).await;
    assert_eq!(auth, json!({"ok": true}), "authenticate must succeed");

    let mut second = ws_connect(handle.addr).await;
    let resp = pickup_envelope(&mut second, &id).await;

    assert_eq!(resp, json!({"ok": false, "error": "Unauthorized"}));
}

#[tokio::test]
async fn should_still_accept_unauthenticated_send_envelope() {
    let handle = ws::start_ws_listener_for_test(60).await;
    let mut stream = ws_connect(handle.addr).await;
    let (_owner, id) = fresh_owner();
    let (challenge_id, pow_solution) = solve_challenge(&mut stream, &id).await;

    let resp = ws_round_trip(
        &mut stream,
        json!({
            "op": "send_envelope",
            "recipient_id": id,
            "envelope": ws::b64_encode(b"ciphertext"),
            "challenge_id": challenge_id,
            "pow_solution": pow_solution,
        }),
    )
    .await;

    assert_eq!(resp, json!({"ok": true}));
}

// ── the default value of the state constructor ──

#[test]
fn should_default_enforcement_on_for_new_with() {
    let state = WsState::new_with(
        Mailbox::new(DEFAULT_MAX_ENVELOPES_PER_RECIPIENT),
        60,
        Duration::from_secs(60),
    );

    assert!(state.enforce_mailbox_auth);
}
