//! WASM sealed 1:1 encrypt/decrypt and sealed fan-out tests (SEAL-4).
//!
//! TDD tests for the sealed bindings, which wrap the Double Ratchet output in an outer layer
//! sealed to the recipient's identity key:
//!  - `encrypt_message_sealed` / `decrypt_message_sealed` — the sealed counterparts of
//!    `encrypt_message` / `decrypt_message`
//!  - `fanout_encrypt_sealed` — one sealed envelope per device, the counterpart of `fanout_encrypt`
//!
//! Each test asserts one behaviour. Error kinds are checked through `WasmError::kind()`, the
//! JS-visible tag, so the contract the browser switches on is what is under test.
//!
//! These run natively (the same `#[test]` harness the CI `test` job uses); `#[wasm_bindgen]` is
//! a no-op off `wasm32-unknown-unknown`, so the functions are plain Rust calls here.

use core_bindings_wasm::{
    create_receiver_session, decrypt_message, decrypt_message_sealed, encrypt_message,
    encrypt_message_sealed, establish_session_from_bundle, fanout_encrypt_sealed, fanout_establish,
    generate_identity, publish_bundle_bytes, FanoutDeviceInput, IdentityHandle, SessionHandle,
};

/// Alice's sender identity and session to a fresh Bob receiver, plus Bob's receiver session.
fn sender_and_receiver() -> (IdentityHandle, SessionHandle, SessionHandle) {
    let bob_identity = generate_identity();
    let bob = create_receiver_session(&bob_identity).expect("receiver session must establish");
    let bundle = publish_bundle_bytes(&bob).expect("bundle publication must succeed");
    let alice_identity = generate_identity();
    let alice =
        establish_session_from_bundle(&alice_identity, &bundle).expect("session must establish");
    (alice_identity, alice, bob)
}

/// A receiver device whose bundle comes from the session that decrypts for it, so a fan-out
/// sender can establish to it and the device can open what it is sent.
fn receiver_device(id: u32) -> (FanoutDeviceInput, SessionHandle) {
    let identity = generate_identity();
    let session = create_receiver_session(&identity).expect("receiver session must establish");
    let bundle = publish_bundle_bytes(&session).expect("bundle publication must succeed");
    (FanoutDeviceInput::new(id, identity.public_bytes(), bundle), session)
}

#[test]
fn should_round_trip_sealed_message_between_two_sessions() {
    let (_alice_identity, mut alice, mut bob) = sender_and_receiver();
    let plaintext = b"sealed hello for bob";

    let sealed = encrypt_message_sealed(&mut alice, plaintext).expect("encrypt must succeed");
    let decrypted = decrypt_message_sealed(&mut bob, &sealed).expect("decrypt must succeed");

    assert_eq!(decrypted.as_slice(), plaintext.as_slice());
}

#[test]
fn should_not_expose_sender_public_key_in_sealed_first_message() {
    let (alice_identity, mut alice, _bob) = sender_and_receiver();
    let alice_public = alice_identity.public_bytes();

    let sealed = encrypt_message_sealed(&mut alice, b"first").expect("encrypt must succeed");

    let leaked = sealed
        .windows(alice_public.len())
        .any(|window| window == alice_public.as_slice());
    assert!(
        !leaked,
        "the sealed first message must not contain the sender's 33-byte public identity key"
    );
}

#[test]
fn should_reject_unsealed_envelope_in_decrypt_message_sealed() {
    let (_alice_identity, mut alice, mut bob) = sender_and_receiver();
    let unsealed = encrypt_message(&mut alice, b"not sealed").expect("encrypt must succeed");

    let err = decrypt_message_sealed(&mut bob, &unsealed)
        .expect_err("an unsealed envelope must be rejected by the sealed decrypt");

    assert_eq!(err.kind(), "Sealed");
}

#[test]
fn should_reject_sealed_envelope_in_plain_decrypt_message() {
    let (_alice_identity, mut alice, mut bob) = sender_and_receiver();
    let sealed = encrypt_message_sealed(&mut alice, b"sealed only").expect("encrypt must succeed");

    let result = decrypt_message(&mut bob, &sealed);

    assert!(
        result.is_err(),
        "a sealed envelope must not decrypt through the plain decrypt path, got: {result:?}"
    );
}

#[test]
fn should_reject_tampered_sealed_message() {
    let (_alice_identity, mut alice, mut bob) = sender_and_receiver();
    let mut sealed = encrypt_message_sealed(&mut alice, b"tamper").expect("encrypt must succeed");

    // The last byte lies inside the AEAD ciphertext/tag, so authentication must fail.
    let last = sealed.len() - 1;
    sealed[last] ^= 0xFF;

    let err = decrypt_message_sealed(&mut bob, &sealed)
        .expect_err("a tampered sealed message must be rejected");

    assert_eq!(err.kind(), "Sealed");
}

#[test]
fn should_refuse_encrypt_message_sealed_on_receiver_only_session() {
    let bob_identity = generate_identity();
    let mut bob = create_receiver_session(&bob_identity).expect("receiver session must establish");

    let err = encrypt_message_sealed(&mut bob, b"no peer to seal to")
        .expect_err("sealed encrypt on a receiver-only session must be refused");

    assert_eq!(err.kind(), "Sealed");
}

#[test]
fn should_fan_out_one_sealed_envelope_per_device() {
    let sender = generate_identity();
    let (first, _first_session) = receiver_device(1);
    let (second, _second_session) = receiver_device(2);
    let (third, _third_session) = receiver_device(3);
    let mut handle = fanout_establish(&sender, vec![first, second, third])
        .expect("fan-out establishment must succeed");

    let envelopes = fanout_encrypt_sealed(&mut handle, b"fan out").expect("fan-out must succeed");

    let recipients: Vec<u32> = envelopes.iter().map(|e| e.device_id()).collect();
    assert_eq!(recipients, vec![1, 2, 3], "one sealed envelope per device");
    for envelope in &envelopes {
        assert!(
            !envelope.envelope().is_empty(),
            "sealed envelope for device {} must not be empty",
            envelope.device_id()
        );
    }
}

#[test]
fn should_let_device_receiver_decrypt_its_sealed_fanout_envelope() {
    let sender = generate_identity();
    let (first, _first_session) = receiver_device(1);
    let (second, mut second_session) = receiver_device(2);
    let mut handle =
        fanout_establish(&sender, vec![first, second]).expect("fan-out establishment must succeed");
    let plaintext = b"for device two only";

    let envelopes = fanout_encrypt_sealed(&mut handle, plaintext).expect("fan-out must succeed");
    let for_second = envelopes
        .iter()
        .find(|e| e.device_id() == 2)
        .expect("device 2 must receive an envelope");
    let decrypted = decrypt_message_sealed(&mut second_session, &for_second.envelope())
        .expect("device 2 must open its sealed envelope");

    assert_eq!(decrypted.as_slice(), plaintext.as_slice());
}
