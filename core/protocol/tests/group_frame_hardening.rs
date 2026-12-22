//! Group frame signature hardening: the signed layout is pinned byte for byte, and sender keys
//! that no honest device generates are refused before any signature is checked.
//!
//! The layout test signs the documented bytes with `libsignal` directly, so a change to the
//! domain tag, the field order or the fields themselves fails here even if `sign_group_frame`
//! and `verify_group_frame` change together.

use libsignal_protocol::IdentityKeyPair;
use protocol::group_frame::{sign_group_frame, verify_group_frame, GroupFrameError};
use rand::TryRngCore;

const GROUP_ID: [u8; 16] = [0x11; 16];
const CIPHERTEXT: &[u8] = b"group ciphertext bytes";

fn keypair() -> IdentityKeyPair {
    IdentityKeyPair::generate(&mut rand::rngs::OsRng.unwrap_err())
}

/// `tag || group_id || sender_key || ciphertext`, built by hand from the documented layout.
fn documented_message(sender_key: &[u8]) -> Vec<u8> {
    let mut message = b"e2e:group-frame:v1".to_vec();
    message.extend_from_slice(&GROUP_ID);
    message.extend_from_slice(sender_key);
    message.extend_from_slice(CIPHERTEXT);
    message
}

/// A signature that verified for a degenerate key before such keys were refused.
fn degenerate_signature() -> [u8; 64] {
    let mut signature = [0u8; 64];
    signature[0] = 0x01;
    signature
}

#[test]
fn should_accept_a_signature_made_over_the_documented_layout() {
    let sender = keypair();
    let sender_key = sender.identity_key().serialize();
    let signature = sender
        .private_key()
        .calculate_signature(
            &documented_message(&sender_key),
            &mut rand::rngs::OsRng.unwrap_err(),
        )
        .expect("sign");

    let result = verify_group_frame(&sender_key, &GROUP_ID, CIPHERTEXT, &signature);

    assert_eq!(result, Ok(()));
}

#[test]
fn should_sign_exactly_the_documented_layout() {
    let sender = keypair();
    let sender_key = sender.identity_key().serialize();
    let signature = sign_group_frame(&sender, &GROUP_ID, CIPHERTEXT).expect("sign");

    let verified = sender
        .identity_key()
        .public_key()
        .verify_signature(&documented_message(&sender_key), &signature);

    assert!(verified);
}

#[test]
fn should_reject_a_signature_made_without_the_domain_tag() {
    let sender = keypair();
    let sender_key = sender.identity_key().serialize();
    let untagged = &documented_message(&sender_key)[b"e2e:group-frame:v1".len()..];
    let signature = sender
        .private_key()
        .calculate_signature(untagged, &mut rand::rngs::OsRng.unwrap_err())
        .expect("sign");

    let result = verify_group_frame(&sender_key, &GROUP_ID, CIPHERTEXT, &signature);

    assert_eq!(result, Err(GroupFrameError::BadSignature));
}

#[test]
fn should_reject_the_all_zero_sender_key() {
    // The zero point has order 1: without this check, signatures for it can be produced by
    // anyone, with no private key.
    let mut sender_key = [0u8; 33];
    sender_key[0] = 0x05;

    let result = verify_group_frame(&sender_key, &GROUP_ID, CIPHERTEXT, &degenerate_signature());

    assert_eq!(result, Err(GroupFrameError::BadSenderKey));
}

#[test]
fn should_reject_a_sender_key_of_order_four() {
    let mut sender_key = [0u8; 33];
    sender_key[0] = 0x05;
    sender_key[1] = 0x01;

    let result = verify_group_frame(&sender_key, &GROUP_ID, CIPHERTEXT, &degenerate_signature());

    assert_eq!(result, Err(GroupFrameError::BadSenderKey));
}

#[test]
fn should_reject_a_second_encoding_of_an_honest_sender_key() {
    // Setting the unused top bit gives different bytes for the same curve point. Accepting it
    // would let one device appear under two keys.
    let sender = keypair();
    let signature = sign_group_frame(&sender, &GROUP_ID, CIPHERTEXT).expect("sign");
    let mut second_encoding = sender.identity_key().serialize().to_vec();
    second_encoding[32] |= 0x80;

    let result = verify_group_frame(&second_encoding, &GROUP_ID, CIPHERTEXT, &signature);

    assert_eq!(result, Err(GroupFrameError::BadSenderKey));
}
