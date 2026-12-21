//! Sealed encrypt / decrypt on [`DoubleRatchetSession`].
//!
//! `encrypt_sealed` wraps the ratchet envelope in an outer layer addressed to the recipient's
//! identity key, so the sender's identity hash and identity key are not visible in the clear.
//! These tests pin the round trip, the metadata-hiding property, and the fail-closed paths.

use crypto::ratchet_session::identity_hash;
use crypto::{
    generate_identity_key_pair, DoubleRatchetSession, IdentityKeyPair, IdentityKeyPairExt,
    SealedSessionError,
};

/// Establish Alice (sender) against Bob (receiver) and return both sessions plus Alice's
/// identity so the tests can refer to her identity hash and key.
async fn established_pair() -> (DoubleRatchetSession, DoubleRatchetSession, IdentityKeyPair) {
    let a_id = generate_identity_key_pair();
    let b_id = generate_identity_key_pair();
    let bob = DoubleRatchetSession::new_bob(&b_id)
        .await
        .expect("bob session");
    let bundle = bob.publish_bundle().expect("bob publishes bundle");
    let alice = DoubleRatchetSession::new_alice(&a_id, &bundle)
        .await
        .expect("alice session");
    (alice, bob, a_id)
}

fn contains_window(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

// ---------------------------------------------------------------------------
// Positive: round trip
// ---------------------------------------------------------------------------

#[tokio::test]
async fn should_round_trip_first_message_sealed() {
    let (mut alice, mut bob, _a_id) = established_pair().await;
    let payload = b"hello from alice, sealed";

    let sealed = alice.encrypt_sealed(payload).await.expect("alice seals");
    let plaintext = bob.decrypt_sealed(&sealed).await.expect("bob opens");

    assert_eq!(plaintext.as_slice(), payload);
}

#[tokio::test]
async fn should_round_trip_several_messages_sealed() {
    let (mut alice, mut bob, _a_id) = established_pair().await;
    let messages: [&[u8]; 3] = [b"one", b"two", b"three"];

    let mut received = Vec::new();
    for message in messages {
        let sealed = alice.encrypt_sealed(message).await.expect("alice seals");
        received.push(bob.decrypt_sealed(&sealed).await.expect("bob opens"));
    }

    assert_eq!(
        received,
        messages.iter().map(|m| m.to_vec()).collect::<Vec<_>>()
    );
}

#[tokio::test]
async fn should_round_trip_sealed_after_session_persistence() {
    let (mut alice, mut bob, a_id) = established_pair().await;
    let first_sealed = alice.encrypt_sealed(b"m1").await.expect("alice seals m1");
    bob.decrypt_sealed(&first_sealed)
        .await
        .expect("bob opens m1");

    let bytes = alice.to_bytes().await.expect("alice to_bytes");
    let mut restored = DoubleRatchetSession::from_bytes(&a_id, &bytes)
        .await
        .expect("restore alice");

    let second_sealed = restored
        .encrypt_sealed(b"m2")
        .await
        .expect("restored alice seals m2");
    let plaintext = bob
        .decrypt_sealed(&second_sealed)
        .await
        .expect("bob opens m2");

    assert_eq!(plaintext.as_slice(), b"m2");
}

// ---------------------------------------------------------------------------
// Positive: metadata is hidden in the sealed bytes
// ---------------------------------------------------------------------------

#[tokio::test]
async fn should_not_expose_sender_identity_hash_in_sealed_bytes() {
    let (mut alice, _bob, a_id) = established_pair().await;
    let hash = identity_hash(&a_id);

    let sealed = alice.encrypt_sealed(b"hi").await.expect("alice seals");

    assert!(
        !contains_window(&sealed, &hash),
        "sealed bytes must not contain the sender identity hash"
    );
}

#[tokio::test]
async fn should_not_expose_sender_identity_key_in_first_sealed_message() {
    let (mut alice, _bob, a_id) = established_pair().await;
    let key = a_id.identity_key().serialize();

    let sealed = alice.encrypt_sealed(b"hi").await.expect("alice seals");

    assert!(
        !contains_window(&sealed, &key),
        "sealed first message must not contain the sender identity key"
    );
}

#[tokio::test]
async fn should_expose_sender_identity_key_in_unsealed_first_message() {
    // Control for the test above: the unsealed first message does carry the sender's identity
    // key, so the absence in the sealed output is a real property and not a test artifact.
    let (mut alice, _bob, a_id) = established_pair().await;
    let key = a_id.identity_key().serialize();

    let unsealed = alice.encrypt(b"hi").await.expect("alice encrypts");

    assert!(
        contains_window(&unsealed, &key),
        "unsealed first message is expected to contain the sender identity key"
    );
}

// ---------------------------------------------------------------------------
// Negative: wrong recipient, tampering, legacy and cross-format input
// ---------------------------------------------------------------------------

#[tokio::test]
async fn should_reject_sealed_message_opened_by_other_identity() {
    let (mut alice, _bob, _a_id) = established_pair().await;
    let sealed = alice
        .encrypt_sealed(b"for bob only")
        .await
        .expect("alice seals");

    let eve_id = generate_identity_key_pair();
    let mut eve = DoubleRatchetSession::new_bob(&eve_id)
        .await
        .expect("third-party receiver");

    let result = eve.decrypt_sealed(&sealed).await;

    assert!(
        matches!(result, Err(SealedSessionError::Seal(_))),
        "a third party must fail at the sealed layer, got {result:?}"
    );
}

#[tokio::test]
async fn should_reject_tampered_sealed_message() {
    let (mut alice, mut bob, _a_id) = established_pair().await;
    let mut sealed = alice.encrypt_sealed(b"hello").await.expect("alice seals");
    let last = sealed.len() - 1;
    sealed[last] ^= 0xff;

    let result = bob.decrypt_sealed(&sealed).await;

    assert!(
        matches!(result, Err(SealedSessionError::Seal(_))),
        "tampered sealed bytes must fail at the sealed layer, got {result:?}"
    );
}

#[tokio::test]
async fn should_reject_legacy_unsealed_envelope_in_decrypt_sealed() {
    let (mut alice, mut bob, _a_id) = established_pair().await;
    let unsealed = alice.encrypt(b"legacy").await.expect("alice encrypts");

    let result = bob.decrypt_sealed(&unsealed).await;

    assert!(
        matches!(result, Err(SealedSessionError::Seal(_))),
        "an unsealed envelope must never reach the ratchet, got {result:?}"
    );
}

#[tokio::test]
async fn should_reject_sealed_envelope_in_plain_decrypt() {
    let (mut alice, mut bob, _a_id) = established_pair().await;
    let sealed = alice.encrypt_sealed(b"sealed").await.expect("alice seals");

    let result = bob.decrypt(&sealed).await;

    assert!(
        result.is_err(),
        "plain decrypt must not accept a sealed envelope, got {result:?}"
    );
}

#[tokio::test]
async fn should_refuse_encrypt_sealed_on_receiver_only_session() {
    let b_id = generate_identity_key_pair();
    let mut bob = DoubleRatchetSession::new_bob(&b_id)
        .await
        .expect("bob session");

    let result = bob.encrypt_sealed(b"no recipient").await;

    assert!(
        matches!(result, Err(SealedSessionError::NoRemoteIdentity)),
        "a receiver-only session has no remote identity to seal to, got {result:?}"
    );
}

#[tokio::test]
async fn should_reject_replayed_sealed_message() {
    let (mut alice, mut bob, _a_id) = established_pair().await;
    let sealed = alice.encrypt_sealed(b"once").await.expect("alice seals");
    bob.decrypt_sealed(&sealed)
        .await
        .expect("first delivery opens");

    let result = bob.decrypt_sealed(&sealed).await;

    assert!(
        matches!(result, Err(SealedSessionError::Session(_))),
        "a replayed sealed message must be rejected by the ratchet, got {result:?}"
    );
}
