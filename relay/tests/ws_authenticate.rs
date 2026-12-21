//! WebSocket `authenticate` op and the owner-only gate (RELAY-AUTH-3).
//!
//! A connection proves it holds an owner key by signing a challenge; the relay binds the
//! key to a recipient id and records the mailbox for that connection only. Enforcement
//! is on by default; with it explicitly turned off the owner-only ops still work without
//! authenticating. With enforcement on they are refused unless the connection has
//! authenticated for the exact recipient id.
//!
//! These tests drive the public wire protocol only.

use std::sync::Arc;
use std::time::Duration;

use futures::{SinkExt, StreamExt};
use libsignal_protocol::IdentityKeyPair;
use protocol::device_list::{derive_link_key, DeviceListEntry, SignedDeviceList};
use protocol::relay_auth::sign_relay_auth;
use rand::TryRngCore;
use relay::mailbox_auth::ConnectionAuth;
use relay::store::{Mailbox, DEFAULT_MAX_ENVELOPES_PER_RECIPIENT};
use relay::ws::{self, WsRequest, WsState};
use serde_json::{json, Value};
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::Message;

// ── helpers (mirror relay/tests/ws_mailbox.rs; test files cannot import each other) ──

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

async fn send_envelope(stream: &mut Ws, recipient_id: &str) -> Value {
    let (challenge_id, pow_solution) = solve_challenge(stream, recipient_id).await;
    ws_round_trip(
        stream,
        json!({
            "op": "send_envelope",
            "recipient_id": recipient_id,
            "envelope": ws::b64_encode(b"ciphertext"),
            "challenge_id": challenge_id,
            "pow_solution": pow_solution,
        }),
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

/// A primary-signed device list for `primary` that lists `device` as device 1.
fn signed_list(primary: &IdentityKeyPair, device: &IdentityKeyPair) -> Vec<u8> {
    SignedDeviceList::sign(
        primary,
        1,
        vec![
            DeviceListEntry {
                device_id: 0,
                identity_key: key_bytes(primary),
                prekey_bundle: vec![1],
            },
            DeviceListEntry {
                device_id: 1,
                identity_key: key_bytes(device),
                prekey_bundle: vec![1],
            },
        ],
    )
    .expect("device list must sign")
    .to_bytes()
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

async fn start_unenforced() -> ws::WsListenerHandle {
    let mut state = WsState::new_with(
        Mailbox::new(DEFAULT_MAX_ENVELOPES_PER_RECIPIENT),
        60,
        Duration::from_secs(60),
    );
    state.enforce_mailbox_auth = false;
    ws::start_ws_listener_for_test_with_state(state).await
}

// ── enforcement off (explicit opt-out) ──

#[tokio::test]
async fn should_accept_bare_mailbox_authenticated_with_its_own_key() {
    let handle = ws::start_ws_listener_for_test(60).await;
    let mut stream = ws_connect(handle.addr).await;
    let owner = identity();
    let recipient = ws::b64_encode(&key_bytes(&owner));

    let resp = authenticate(&mut stream, &recipient, &owner).await;

    assert_eq!(resp, json!({"ok": true}));
}

#[tokio::test]
async fn should_refuse_bare_mailbox_when_key_signed_by_another_key() {
    let handle = ws::start_ws_listener_for_test(60).await;
    let mut stream = ws_connect(handle.addr).await;
    let owner = identity();
    let attacker = identity();
    let recipient = ws::b64_encode(&key_bytes(&owner));

    let resp = authenticate_with(
        &mut stream,
        &recipient,
        &key_bytes(&owner),
        &attacker,
        &recipient,
    )
    .await;

    assert_eq!(resp, json!({"ok": false, "error": "Unauthorized"}));
}

#[tokio::test]
async fn should_refuse_signature_made_over_a_different_recipient_id() {
    let handle = ws::start_ws_listener_for_test(60).await;
    let mut stream = ws_connect(handle.addr).await;
    let owner = identity();
    let recipient = ws::b64_encode(&key_bytes(&owner));
    let other = derive_link_key(&key_bytes(&owner)).unwrap();

    let resp = authenticate_with(&mut stream, &recipient, &key_bytes(&owner), &owner, &other).await;

    assert_eq!(resp, json!({"ok": false, "error": "Unauthorized"}));
}

#[tokio::test]
async fn should_refuse_reused_challenge_id_after_successful_authenticate() {
    let handle = ws::start_ws_listener_for_test(60).await;
    let mut stream = ws_connect(handle.addr).await;
    let owner = identity();
    let recipient = ws::b64_encode(&key_bytes(&owner));
    let (challenge_id, nonce) = request_challenge(&mut stream, &recipient).await;
    let body = json!({
        "op": "authenticate",
        "recipient_id": recipient,
        "challenge_id": challenge_id,
        "owner_key": ws::b64_encode(&key_bytes(&owner)),
        "signature": sign_b64(&owner, &recipient, &nonce),
    });
    let first = ws_round_trip(&mut stream, body.clone()).await;
    assert_eq!(first, json!({"ok": true}), "first use must succeed");

    let second = ws_round_trip(&mut stream, body).await;

    assert_eq!(second, json!({"ok": false, "error": "Unauthorized"}));
}

#[tokio::test]
async fn should_refuse_unknown_challenge_id() {
    let handle = ws::start_ws_listener_for_test(60).await;
    let mut stream = ws_connect(handle.addr).await;
    let owner = identity();
    let recipient = ws::b64_encode(&key_bytes(&owner));
    let body = json!({
        "op": "authenticate",
        "recipient_id": recipient,
        "challenge_id": "00".repeat(16),
        "owner_key": ws::b64_encode(&key_bytes(&owner)),
        "signature": sign_b64(&owner, &recipient, &[0u8; 16]),
    });

    let resp = ws_round_trip(&mut stream, body).await;

    assert_eq!(resp, json!({"ok": false, "error": "Unauthorized"}));
}

#[tokio::test]
async fn should_report_invalid_base64_and_consume_the_challenge() {
    let handle = ws::start_ws_listener_for_test(60).await;
    let mut stream = ws_connect(handle.addr).await;
    let owner = identity();
    let recipient = ws::b64_encode(&key_bytes(&owner));
    let (challenge_id, nonce) = request_challenge(&mut stream, &recipient).await;
    let bad = json!({
        "op": "authenticate",
        "recipient_id": recipient,
        "challenge_id": challenge_id,
        "owner_key": "not base64!",
        "signature": sign_b64(&owner, &recipient, &nonce),
    });
    let first = ws_round_trip(&mut stream, bad).await;
    assert_eq!(first, json!({"ok": false, "error": "InvalidBase64"}));

    let retry = json!({
        "op": "authenticate",
        "recipient_id": recipient,
        "challenge_id": challenge_id,
        "owner_key": ws::b64_encode(&key_bytes(&owner)),
        "signature": sign_b64(&owner, &recipient, &nonce),
    });
    let second = ws_round_trip(&mut stream, retry).await;

    assert_eq!(second, json!({"ok": false, "error": "Unauthorized"}));
}

#[tokio::test]
async fn should_refuse_owner_key_that_is_not_an_identity_key_length() {
    let handle = ws::start_ws_listener_for_test(60).await;
    let mut stream = ws_connect(handle.addr).await;
    let owner = identity();
    let short_key = vec![5u8; 32];
    let recipient = ws::b64_encode(&short_key);

    let resp = authenticate_with(&mut stream, &recipient, &short_key, &owner, &recipient).await;

    assert_eq!(resp, json!({"ok": false, "error": "Unauthorized"}));
}

#[tokio::test]
async fn should_refuse_alphabetic_name_as_mailbox() {
    let handle = ws::start_ws_listener_for_test(60).await;
    let mut stream = ws_connect(handle.addr).await;
    let owner = identity();

    let resp = authenticate(&mut stream, "alice", &owner).await;

    assert_eq!(resp, json!({"ok": false, "error": "Unauthorized"}));
}

#[tokio::test]
async fn should_accept_link_mailbox_derived_from_owner_key() {
    let handle = ws::start_ws_listener_for_test(60).await;
    let mut stream = ws_connect(handle.addr).await;
    let owner = identity();
    let link = derive_link_key(&key_bytes(&owner)).unwrap();

    let resp = authenticate(&mut stream, &link, &owner).await;

    assert_eq!(resp, json!({"ok": true}));
}

#[tokio::test]
async fn should_refuse_link_mailbox_derived_from_another_key() {
    let handle = ws::start_ws_listener_for_test(60).await;
    let mut stream = ws_connect(handle.addr).await;
    let owner = identity();
    let other = identity();
    let link = derive_link_key(&key_bytes(&other)).unwrap();

    let resp = authenticate(&mut stream, &link, &owner).await;

    assert_eq!(resp, json!({"ok": false, "error": "Unauthorized"}));
}

#[tokio::test]
async fn should_accept_linked_device_listed_under_account_primary() {
    let handle = ws::start_ws_listener_for_test(60).await;
    let mut stream = ws_connect(handle.addr).await;
    let primary = identity();
    let device = identity();
    let account = ws::b64_encode(&key_bytes(&primary));
    let blob = signed_list(&primary, &device);
    let owned = authenticate(&mut stream, &account, &primary).await;
    assert_eq!(owned, json!({"ok": true}), "primary must authenticate");
    let published = publish_discovery(&mut stream, &account, &blob).await;
    assert_eq!(published, json!({"ok": true}), "publish must succeed");

    let resp = authenticate(&mut stream, &format!("{account}:1"), &device).await;

    assert_eq!(resp, json!({"ok": true}));
}

#[tokio::test]
async fn should_refuse_linked_device_id_not_present_in_device_list() {
    let handle = ws::start_ws_listener_for_test(60).await;
    let mut stream = ws_connect(handle.addr).await;
    let primary = identity();
    let device = identity();
    let account = ws::b64_encode(&key_bytes(&primary));
    let blob = signed_list(&primary, &device);
    let owned = authenticate(&mut stream, &account, &primary).await;
    assert_eq!(owned, json!({"ok": true}), "primary must authenticate");
    let published = publish_discovery(&mut stream, &account, &blob).await;
    assert_eq!(published, json!({"ok": true}), "publish must succeed");

    let resp = authenticate(&mut stream, &format!("{account}:2"), &device).await;

    assert_eq!(resp, json!({"ok": false, "error": "Unauthorized"}));
}

#[tokio::test]
async fn should_refuse_linked_device_when_no_device_list_was_published() {
    let handle = ws::start_ws_listener_for_test(60).await;
    let mut stream = ws_connect(handle.addr).await;
    let primary = identity();
    let device = identity();
    let account = ws::b64_encode(&key_bytes(&primary));

    let resp = authenticate(&mut stream, &format!("{account}:1"), &device).await;

    assert_eq!(resp, json!({"ok": false, "error": "Unauthorized"}));
}

#[tokio::test]
async fn should_rate_limit_authenticate_per_recipient_id() {
    let handle = ws::start_ws_listener_for_test(3).await;
    let mut stream = ws_connect(handle.addr).await;
    let owner = identity();
    let recipient = ws::b64_encode(&key_bytes(&owner));
    // Three budget tokens: challenge, authenticate, challenge. The fourth op is refused.
    let (first_id, first_nonce) = request_challenge(&mut stream, &recipient).await;
    let first = ws_round_trip(
        &mut stream,
        json!({
            "op": "authenticate",
            "recipient_id": recipient,
            "challenge_id": first_id,
            "owner_key": ws::b64_encode(&key_bytes(&owner)),
            "signature": sign_b64(&owner, &recipient, &first_nonce),
        }),
    )
    .await;
    assert_eq!(
        first,
        json!({"ok": true}),
        "first authenticate must succeed"
    );
    let (second_id, second_nonce) = request_challenge(&mut stream, &recipient).await;

    let resp = ws_round_trip(
        &mut stream,
        json!({
            "op": "authenticate",
            "recipient_id": recipient,
            "challenge_id": second_id,
            "owner_key": ws::b64_encode(&key_bytes(&owner)),
            "signature": sign_b64(&owner, &recipient, &second_nonce),
        }),
    )
    .await;

    assert_eq!(resp, json!({"ok": false, "error": "RateLimitExceeded"}));
}

#[tokio::test]
async fn should_serve_pickup_without_authenticate_when_enforcement_is_off() {
    let handle = start_unenforced().await;
    let mut stream = ws_connect(handle.addr).await;

    let resp = pickup_envelope(&mut stream, "unauthenticated-pickup").await;

    assert_eq!(resp, json!({"ok": false, "error": "NotFound"}));
}

// ── enforcement on ──

#[tokio::test]
async fn should_refuse_pickup_before_authenticate_when_enforced() {
    let handle = start_enforced().await;
    let mut stream = ws_connect(handle.addr).await;
    let owner = identity();
    let recipient = ws::b64_encode(&key_bytes(&owner));

    let resp = pickup_envelope(&mut stream, &recipient).await;

    assert_eq!(resp, json!({"ok": false, "error": "Unauthorized"}));
}

#[tokio::test]
async fn should_refuse_publish_prekey_before_authenticate_when_enforced() {
    let handle = start_enforced().await;
    let mut stream = ws_connect(handle.addr).await;
    let owner = identity();
    let recipient = ws::b64_encode(&key_bytes(&owner));

    // The gate runs before PoW, so a bogus challenge and solution must still be refused as
    // Unauthorized rather than PowFailed.
    let resp = ws_round_trip(
        &mut stream,
        json!({
            "op": "publish_prekey",
            "recipient_id": recipient,
            "bundle": "AAAA",
            "challenge_id": "00".repeat(16),
            "pow_solution": "AAAAAAAAAAA=",
        }),
    )
    .await;

    assert_eq!(resp, json!({"ok": false, "error": "Unauthorized"}));
}

#[tokio::test]
async fn should_refuse_publish_discovery_before_authenticate_when_enforced() {
    let handle = start_enforced().await;
    let mut stream = ws_connect(handle.addr).await;
    let owner = identity();
    let recipient = ws::b64_encode(&key_bytes(&owner));

    let resp = ws_round_trip(
        &mut stream,
        json!({
            "op": "publish_discovery",
            "recipient_id": recipient,
            "discovery": "AAAA",
            "challenge_id": "00".repeat(16),
            "pow_solution": "AAAAAAAAAAA=",
        }),
    )
    .await;

    assert_eq!(resp, json!({"ok": false, "error": "Unauthorized"}));
}

#[tokio::test]
async fn should_serve_pickup_on_the_authenticated_connection_when_enforced() {
    let handle = start_enforced().await;
    let mut stream = ws_connect(handle.addr).await;
    let owner = identity();
    let recipient = ws::b64_encode(&key_bytes(&owner));
    let auth = authenticate(&mut stream, &recipient, &owner).await;
    assert_eq!(auth, json!({"ok": true}), "authenticate must succeed");

    let resp = pickup_envelope(&mut stream, &recipient).await;

    assert_eq!(resp, json!({"ok": false, "error": "NotFound"}));
}

#[tokio::test]
async fn should_refuse_pickup_on_a_second_connection_that_did_not_authenticate() {
    let handle = start_enforced().await;
    let mut first = ws_connect(handle.addr).await;
    let mut second = ws_connect(handle.addr).await;
    let owner = identity();
    let recipient = ws::b64_encode(&key_bytes(&owner));
    let auth = authenticate(&mut first, &recipient, &owner).await;
    assert_eq!(auth, json!({"ok": true}), "authenticate must succeed");

    let resp = pickup_envelope(&mut second, &recipient).await;

    assert_eq!(resp, json!({"ok": false, "error": "Unauthorized"}));
}

#[tokio::test]
async fn should_refuse_pickup_for_a_mailbox_other_than_the_authenticated_one() {
    let handle = start_enforced().await;
    let mut stream = ws_connect(handle.addr).await;
    let owner = identity();
    let recipient = ws::b64_encode(&key_bytes(&owner));
    let auth = authenticate(&mut stream, &recipient, &owner).await;
    assert_eq!(auth, json!({"ok": true}), "authenticate must succeed");

    let resp = pickup_envelope(&mut stream, "someone-else").await;

    assert_eq!(resp, json!({"ok": false, "error": "Unauthorized"}));
}

#[tokio::test]
async fn should_accept_send_envelope_without_authenticate_when_enforced() {
    let handle = start_enforced().await;
    let mut stream = ws_connect(handle.addr).await;

    let resp = send_envelope(&mut stream, "sendable-without-auth").await;

    assert_eq!(resp, json!({"ok": true}));
}

#[tokio::test]
async fn should_not_gate_lookup_prekey_when_enforced() {
    let handle = start_enforced().await;
    let mut stream = ws_connect(handle.addr).await;

    let resp = ws_round_trip(
        &mut stream,
        json!({"op": "lookup_prekey", "recipient_id": "lookup-without-auth"}),
    )
    .await;

    assert_eq!(resp, json!({"ok": false, "error": "NotFound"}));
}

#[tokio::test]
async fn should_not_gate_lookup_discovery_when_enforced() {
    let handle = start_enforced().await;
    let mut stream = ws_connect(handle.addr).await;

    let resp = ws_round_trip(
        &mut stream,
        json!({"op": "lookup_discovery", "recipient_id": "lookup-without-auth"}),
    )
    .await;

    assert_eq!(resp, json!({"ok": false, "error": "NotFound"}));
}

#[tokio::test]
async fn should_issue_challenge_without_authenticate_when_enforced() {
    let handle = start_enforced().await;
    let mut stream = ws_connect(handle.addr).await;

    let resp = ws_round_trip(
        &mut stream,
        json!({"op": "challenge", "recipient_id": "challenge-without-auth"}),
    )
    .await;

    assert_eq!(resp["ok"], true);
    assert!(
        resp["challenge_id"].is_string(),
        "challenge_id must be issued"
    );
}

// ── logging ──

/// A `MakeWriter` that appends everything written to a shared buffer.
#[derive(Clone, Default)]
struct CapturedLog(Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for CapturedLog {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn should_log_refused_authenticate_at_warn_without_secrets() {
    let owner = identity();
    let other = identity();
    let owner_b64 = ws::b64_encode(&key_bytes(&owner));
    // A valid signature by `owner`, but the bare id belongs to `other`, so binding refuses.
    let recipient = ws::b64_encode(&key_bytes(&other));
    let state = Arc::new(WsState::new_with(
        Mailbox::new(DEFAULT_MAX_ENVELOPES_PER_RECIPIENT),
        60,
        Duration::from_secs(60),
    ));
    let mut auth = ConnectionAuth::new();
    let challenge = ws::handle_request_on_connection(
        serde_json::from_value::<WsRequest>(json!({"op": "challenge", "recipient_id": recipient}))
            .unwrap(),
        &state,
        &mut auth,
    )
    .await;
    let challenge = serde_json::to_value(&challenge).unwrap();
    let challenge_id = challenge["challenge_id"].as_str().unwrap().to_string();
    let wire = ws::b64_decode(challenge["challenge"].as_str().unwrap()).unwrap();
    let context_len = u16::from_be_bytes([wire[0], wire[1]]) as usize;
    let nonce = wire[2 + context_len..2 + context_len + 16].to_vec();
    let signature = sign_b64(&owner, &recipient, &nonce);
    let request = serde_json::from_value::<WsRequest>(json!({
        "op": "authenticate",
        "recipient_id": recipient,
        "challenge_id": challenge_id,
        "owner_key": owner_b64,
        "signature": signature,
    }))
    .unwrap();

    let sink = CapturedLog::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer({
            let sink = sink.clone();
            move || sink.clone()
        })
        .with_ansi(false)
        .with_max_level(tracing::Level::TRACE)
        .finish();
    let guard = tracing::subscriber::set_default(subscriber);
    let resp = ws::handle_request_on_connection(request, &state, &mut auth).await;
    drop(guard);

    assert_eq!(
        serde_json::to_value(&resp).unwrap(),
        json!({"ok": false, "error": "Unauthorized"})
    );
    let logged = String::from_utf8_lossy(&sink.0.lock().unwrap()).into_owned();
    assert!(
        logged.contains("WARN"),
        "refusal must log at WARN, got: {logged:?}"
    );
    assert!(
        logged.contains("ws: authenticate refused"),
        "refusal must be logged, got: {logged:?}"
    );
    assert!(
        logged.contains(&recipient[..8]),
        "the truncated recipient id must be logged, got: {logged:?}"
    );
    assert!(
        !logged.contains(&recipient),
        "full recipient id must not be logged"
    );
    assert!(!logged.contains(&owner_b64), "owner key must not be logged");
    assert!(!logged.contains(&signature), "signature must not be logged");
    assert!(
        !logged.contains(&challenge_id),
        "challenge id must not be logged"
    );
}
