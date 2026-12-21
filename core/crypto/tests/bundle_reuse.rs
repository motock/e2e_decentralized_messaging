//! A published prekey bundle is fetched by every new contact until it is replaced, so one
//! receiver session must accept a first message from more than one sender.

use crypto::{generate_identity_key_pair, DoubleRatchetSession};

#[tokio::test]
async fn two_senders_can_each_start_a_session_from_the_same_bundle() {
    let bob_id = generate_identity_key_pair();
    let mut bob = DoubleRatchetSession::new_bob(&bob_id).await.unwrap();
    let bundle = bob.publish_bundle().unwrap();
    let mut alice = DoubleRatchetSession::new_alice(&generate_identity_key_pair(), &bundle)
        .await
        .unwrap();
    let mut carol = DoubleRatchetSession::new_alice(&generate_identity_key_pair(), &bundle)
        .await
        .unwrap();
    let from_alice = alice.encrypt(b"from alice").await.unwrap();
    let from_carol = carol.encrypt(b"from carol").await.unwrap();

    assert_eq!(bob.decrypt(&from_alice).await.unwrap(), b"from alice");
    assert_eq!(bob.decrypt(&from_carol).await.unwrap(), b"from carol");
}

#[tokio::test]
async fn a_replayed_first_message_is_rejected() {
    let bob_id = generate_identity_key_pair();
    let mut bob = DoubleRatchetSession::new_bob(&bob_id).await.unwrap();
    let bundle = bob.publish_bundle().unwrap();
    let mut alice = DoubleRatchetSession::new_alice(&generate_identity_key_pair(), &bundle)
        .await
        .unwrap();
    let first = alice.encrypt(b"once").await.unwrap();
    bob.decrypt(&first).await.unwrap();

    assert!(bob.decrypt(&first).await.is_err());
}

#[tokio::test]
async fn a_restored_receiver_still_accepts_a_new_sender() {
    let bob_id = generate_identity_key_pair();
    let mut bob = DoubleRatchetSession::new_bob(&bob_id).await.unwrap();
    let bundle = bob.publish_bundle().unwrap();
    let mut alice = DoubleRatchetSession::new_alice(&generate_identity_key_pair(), &bundle)
        .await
        .unwrap();
    bob.decrypt(&alice.encrypt(b"from alice").await.unwrap())
        .await
        .unwrap();
    let saved = bob.to_bytes().await.unwrap();
    let mut restored = DoubleRatchetSession::from_bytes(&bob_id, &saved)
        .await
        .unwrap();
    let mut carol = DoubleRatchetSession::new_alice(&generate_identity_key_pair(), &bundle)
        .await
        .unwrap();

    let from_carol = carol.encrypt(b"from carol").await.unwrap();

    assert_eq!(restored.decrypt(&from_carol).await.unwrap(), b"from carol");
}
