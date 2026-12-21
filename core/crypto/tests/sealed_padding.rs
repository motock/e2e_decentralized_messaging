use crypto::sealed_envelope::{seal_envelope, SealedEnvelopeError};
use crypto::{generate_identity_key_pair, DoubleRatchetSession, IdentityKeyPair, SealedSessionError};

async fn established_pair() -> (DoubleRatchetSession, DoubleRatchetSession, IdentityKeyPair) {
    let a_id = generate_identity_key_pair();
    let b_id = generate_identity_key_pair();
    let bob = DoubleRatchetSession::new_bob(&b_id).await.expect("bob session");
    let bundle = bob.publish_bundle().expect("bob publishes bundle");
    let alice = DoubleRatchetSession::new_alice(&a_id, &bundle).await.expect("alice session");
    (alice, bob, b_id)
}

async fn sealed_len(plaintext_len: usize) -> usize {
    let (mut alice, _bob, _b_id) = established_pair().await;
    alice.encrypt_sealed(&vec![7u8; plaintext_len]).await.expect("seal").len()
}

#[tokio::test]
async fn should_produce_equal_sealed_lengths_for_one_and_two_hundred_bytes() {
    assert_eq!(sealed_len(1).await, sealed_len(200).await);
}

#[tokio::test]
async fn should_produce_equal_sealed_lengths_for_empty_and_255_bytes() {
    assert_eq!(sealed_len(0).await, sealed_len(255).await);
}

#[tokio::test]
async fn should_grow_by_one_block_at_256_bytes() {
    assert_eq!(sealed_len(256).await, sealed_len(255).await + 256);
}

#[tokio::test]
async fn should_round_trip_message_ending_in_zero_bytes() {
    let (mut alice, mut bob, _b_id) = established_pair().await;
    let message = [1u8, 2, 0, 0, 0];
    let sealed = alice.encrypt_sealed(&message).await.expect("seal");
    assert_eq!(bob.decrypt_sealed(&sealed).await.expect("open"), message);
}

#[tokio::test]
async fn should_reject_sealed_envelope_whose_inner_message_is_unpadded() {
    let (mut alice, mut bob, b_id) = established_pair().await;
    let inner = alice.encrypt(b"unpadded").await.expect("encrypt");
    let sealed = seal_envelope(b_id.identity_key(), &inner).expect("seal");
    let result = bob.decrypt_sealed(&sealed).await;
    assert!(matches!(result, Err(SealedSessionError::Seal(SealedEnvelopeError::Malformed))));
}
