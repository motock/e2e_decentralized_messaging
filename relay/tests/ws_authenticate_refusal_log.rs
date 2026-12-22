//! The log line for a refused `authenticate` (RELAY-AUTH-3).
//!
//! This test lives in a file of its own on purpose. `tracing` caches, process-wide, whether
//! any subscriber is interested in a log call site. In a file shared with other tests, a
//! parallel test that reaches the same call site with no subscriber can leave that cache
//! saying "nobody is listening" just as this test installs its capturing subscriber, and the
//! captured log comes back empty. Alone in its own test binary, nothing else touches the
//! call site.

use std::sync::Arc;
use std::time::Duration;

use libsignal_protocol::IdentityKeyPair;
use protocol::relay_auth::sign_relay_auth;
use rand::TryRngCore;
use relay::mailbox_auth::ConnectionAuth;
use relay::store::{Mailbox, DEFAULT_MAX_ENVELOPES_PER_RECIPIENT};
use relay::ws::{self, WsRequest, WsState};
use serde_json::json;

// ── helpers (mirror relay/tests/ws_authenticate.rs; test files cannot import each other) ──

fn identity() -> IdentityKeyPair {
    IdentityKeyPair::generate(&mut rand::rngs::OsRng.unwrap_err())
}

fn key_bytes(pair: &IdentityKeyPair) -> Vec<u8> {
    pair.identity_key().serialize().into_vec()
}

/// Base64 of the relay-auth signature by `signer` over `signed_recipient` and `nonce`.
fn sign_b64(signer: &IdentityKeyPair, signed_recipient: &str, nonce: &[u8]) -> String {
    ws::b64_encode(&sign_relay_auth(signer, signed_recipient, nonce).expect("sign must succeed"))
}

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
