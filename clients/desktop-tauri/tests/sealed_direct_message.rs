use clients_desktop_tauri::direct_message::{open_incoming, seal_outgoing};
use core_crypto::ratchet_session::identity_hash;
use core_crypto::{generate_identity_key_pair, DoubleRatchetSession, IdentityKeyPair};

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

#[tokio::test]
async fn should_round_trip_a_sealed_direct_message() {
    let (mut alice, mut bob, _a_id) = established_pair().await;
    let sealed = seal_outgoing(&mut alice, b"hello").await.expect("seal");
    let plaintext = open_incoming(&mut bob, &sealed).await.expect("open");
    assert_eq!(plaintext, b"hello");
}

#[tokio::test]
async fn should_not_expose_sender_identity_hash_in_outgoing_envelope() {
    let (mut alice, _bob, a_id) = established_pair().await;
    let sealed = seal_outgoing(&mut alice, b"hello").await.expect("seal");
    assert!(!contains_window(&sealed, &identity_hash(&a_id)));
}

#[tokio::test]
async fn should_not_expose_sender_identity_key_in_first_outgoing_envelope() {
    let (mut alice, _bob, a_id) = established_pair().await;
    let sealed = seal_outgoing(&mut alice, b"hello").await.expect("seal");
    assert!(!contains_window(&sealed, &a_id.identity_key().serialize()));
}

#[tokio::test]
async fn should_produce_an_envelope_plain_decrypt_rejects() {
    let (mut alice, mut bob, _a_id) = established_pair().await;
    let sealed = seal_outgoing(&mut alice, b"hello").await.expect("seal");
    assert!(bob.decrypt(&sealed).await.is_err());
}

#[tokio::test]
async fn should_reject_a_legacy_unsealed_envelope_on_receive() {
    let (mut alice, mut bob, _a_id) = established_pair().await;
    let legacy = alice.encrypt(b"hi").await.unwrap();
    assert!(open_incoming(&mut bob, &legacy).await.is_err());
}

#[tokio::test]
async fn should_reject_a_tampered_envelope_on_receive() {
    let (mut alice, mut bob, _a_id) = established_pair().await;
    let mut sealed = seal_outgoing(&mut alice, b"hello").await.expect("seal");
    let last = sealed.len() - 1;
    sealed[last] ^= 0x01;
    assert!(open_incoming(&mut bob, &sealed).await.is_err());
}

#[tokio::test]
async fn should_reject_an_empty_envelope_on_receive() {
    let (_alice, mut bob, _a_id) = established_pair().await;
    assert!(open_incoming(&mut bob, &[]).await.is_err());
}

#[tokio::test]
async fn should_refuse_to_seal_on_a_receiver_only_session() {
    let (_alice, mut bob, _a_id) = established_pair().await;
    assert!(seal_outgoing(&mut bob, b"hi").await.is_err());
}

#[tokio::test]
async fn should_not_leak_key_bytes_in_the_error_message() {
    let (mut alice, mut bob, a_id) = established_pair().await;
    let legacy = alice.encrypt(b"hi").await.unwrap();
    let err = open_incoming(&mut bob, &legacy)
        .await
        .expect_err("legacy must be rejected");
    let message = format!("{:?}", err);
    let prefix_hex: String = identity_hash(&a_id)[..8]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    assert!(!message.is_empty());
    assert!(!message.contains(&prefix_hex));
}
