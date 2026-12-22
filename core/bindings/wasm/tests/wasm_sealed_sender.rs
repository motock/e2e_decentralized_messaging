//! `decrypt_message_sealed_with_sender`: a decrypted 1:1 message names the device that sent it.
//!
//! One receiver session serves every peer, so the plaintext alone does not say who wrote it.
//! Each test asserts one behaviour; error kinds are checked through `WasmError::kind()`.

use core_bindings_wasm::{
    create_receiver_session, decrypt_message_sealed, decrypt_message_sealed_with_sender,
    encrypt_message, encrypt_message_sealed, establish_session_from_bundle, generate_identity,
    publish_bundle_bytes, IdentityHandle, SessionHandle,
};

/// A receiver session and the bundle peers use to reach it.
fn receiver() -> (SessionHandle, Vec<u8>) {
    let identity = generate_identity();
    let session = create_receiver_session(&identity).expect("receiver session must establish");
    let bundle = publish_bundle_bytes(&session).expect("bundle publication must succeed");
    (session, bundle)
}

/// A new peer with a sender session to the receiver that published `bundle`.
fn sender_to(bundle: &[u8]) -> (IdentityHandle, SessionHandle) {
    let identity = generate_identity();
    let session = establish_session_from_bundle(&identity, bundle).expect("session must establish");
    (identity, session)
}

#[test]
fn should_return_the_plaintext() {
    let (mut bob, bundle) = receiver();
    let (_alice_identity, mut alice) = sender_to(&bundle);
    let sealed = encrypt_message_sealed(&mut alice, b"hello bob").expect("encrypt");

    let message = decrypt_message_sealed_with_sender(&mut bob, &sealed).expect("decrypt");

    assert_eq!(message.plaintext(), b"hello bob");
}

#[test]
fn should_return_the_senders_public_identity_key() {
    let (mut bob, bundle) = receiver();
    let (alice_identity, mut alice) = sender_to(&bundle);
    let sealed = encrypt_message_sealed(&mut alice, b"hello bob").expect("encrypt");

    let message = decrypt_message_sealed_with_sender(&mut bob, &sealed).expect("decrypt");

    assert_eq!(message.sender_identity_key(), alice_identity.public_bytes());
}

#[test]
fn should_name_the_second_of_two_peers_on_one_receiver_session() {
    let (mut bob, bundle) = receiver();
    let (_alice_identity, mut alice) = sender_to(&bundle);
    let (mallory_identity, mut mallory) = sender_to(&bundle);
    let from_alice = encrypt_message_sealed(&mut alice, b"from alice").expect("encrypt");
    let from_mallory = encrypt_message_sealed(&mut mallory, b"from mallory").expect("encrypt");
    decrypt_message_sealed_with_sender(&mut bob, &from_alice).expect("decrypt alice");

    let message = decrypt_message_sealed_with_sender(&mut bob, &from_mallory).expect("decrypt");

    assert_eq!(
        message.sender_identity_key(),
        mallory_identity.public_bytes()
    );
}

#[test]
fn should_still_name_the_first_peer_after_another_peer_has_written() {
    let (mut bob, bundle) = receiver();
    let (alice_identity, mut alice) = sender_to(&bundle);
    let (_mallory_identity, mut mallory) = sender_to(&bundle);
    let first = encrypt_message_sealed(&mut alice, b"one").expect("encrypt");
    let from_mallory = encrypt_message_sealed(&mut mallory, b"from mallory").expect("encrypt");
    let second = encrypt_message_sealed(&mut alice, b"two").expect("encrypt");
    decrypt_message_sealed_with_sender(&mut bob, &first).expect("decrypt first");
    decrypt_message_sealed_with_sender(&mut bob, &from_mallory).expect("decrypt mallory");

    let message = decrypt_message_sealed_with_sender(&mut bob, &second).expect("decrypt second");

    assert_eq!(message.sender_identity_key(), alice_identity.public_bytes());
}

#[test]
fn should_return_a_33_byte_key() {
    let (mut bob, bundle) = receiver();
    let (_alice_identity, mut alice) = sender_to(&bundle);
    let sealed = encrypt_message_sealed(&mut alice, b"hello bob").expect("encrypt");

    let message = decrypt_message_sealed_with_sender(&mut bob, &sealed).expect("decrypt");

    assert_eq!(message.sender_identity_key().len(), 33);
}

#[test]
fn should_reject_a_tampered_envelope() {
    let (mut bob, bundle) = receiver();
    let (_alice_identity, mut alice) = sender_to(&bundle);
    let mut sealed = encrypt_message_sealed(&mut alice, b"hello bob").expect("encrypt");
    let last = sealed.len() - 1;
    sealed[last] ^= 0x01;

    let error = decrypt_message_sealed_with_sender(&mut bob, &sealed)
        .expect_err("a tampered envelope must be rejected");

    assert_eq!(error.kind(), "Sealed");
}

#[test]
fn should_reject_an_unsealed_envelope() {
    let (mut bob, bundle) = receiver();
    let (_alice_identity, mut alice) = sender_to(&bundle);
    let unsealed = encrypt_message(&mut alice, b"hello bob").expect("encrypt");

    let error = decrypt_message_sealed_with_sender(&mut bob, &unsealed)
        .expect_err("an unsealed envelope must be rejected");

    assert_eq!(error.kind(), "Sealed");
}

#[test]
fn should_reject_empty_input() {
    let (mut bob, _bundle) = receiver();

    let error = decrypt_message_sealed_with_sender(&mut bob, &[])
        .expect_err("empty input must be rejected");

    assert_eq!(error.kind(), "Sealed");
}

#[test]
fn should_reject_an_envelope_sealed_to_another_receiver() {
    let (mut bob, _bob_bundle) = receiver();
    let (_carol, carol_bundle) = receiver();
    let (_alice_identity, mut alice) = sender_to(&carol_bundle);
    let sealed = encrypt_message_sealed(&mut alice, b"for carol").expect("encrypt");

    let error = decrypt_message_sealed_with_sender(&mut bob, &sealed)
        .expect_err("an envelope for another receiver must be rejected");

    assert_eq!(error.kind(), "Sealed");
}

#[test]
fn should_reject_the_same_envelope_delivered_twice() {
    let (mut bob, bundle) = receiver();
    let (_alice_identity, mut alice) = sender_to(&bundle);
    let sealed = encrypt_message_sealed(&mut alice, b"hello bob").expect("encrypt");
    decrypt_message_sealed_with_sender(&mut bob, &sealed).expect("first delivery");

    let result = decrypt_message_sealed_with_sender(&mut bob, &sealed);

    assert!(result.is_err());
}

#[test]
fn should_leave_decrypt_message_sealed_returning_the_same_plaintext() {
    let (mut bob, bundle) = receiver();
    let (_alice_identity, mut alice) = sender_to(&bundle);
    let sealed = encrypt_message_sealed(&mut alice, b"hello bob").expect("encrypt");

    let plaintext = decrypt_message_sealed(&mut bob, &sealed).expect("decrypt");

    assert_eq!(plaintext, b"hello bob");
}
