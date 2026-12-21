use libsignal_protocol::IdentityKeyPair;
use protocol::relay_auth::{
    relay_auth_message, sign_relay_auth, verify_relay_auth, RelayAuthError,
};
use rand::TryRngCore;

fn generate_owner() -> IdentityKeyPair {
    IdentityKeyPair::generate(&mut rand::rngs::OsRng.unwrap_err())
}

fn nonce() -> Vec<u8> {
    (0u8..16).collect()
}

fn decode_hex(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("valid hex literal"))
        .collect()
}

#[test]
fn should_encode_message_matching_golden_vector() {
    let message = relay_auth_message("abc", &nonce()).expect("valid inputs");

    assert_eq!(
        message,
        decode_hex(
            "6532653a72656c61792d617574683a763100000003616263000102030405060708090a0b0c0d0e0f"
        )
    );
}

#[test]
fn should_reject_empty_recipient_id() {
    let result = relay_auth_message("", &nonce());

    assert_eq!(result, Err(RelayAuthError::BadRecipientId));
}

#[test]
fn should_accept_256_byte_recipient_id() {
    let recipient_id = "a".repeat(256);

    let result = relay_auth_message(&recipient_id, &nonce());

    assert!(result.is_ok());
}

#[test]
fn should_reject_257_byte_recipient_id() {
    let recipient_id = "a".repeat(257);

    let result = relay_auth_message(&recipient_id, &nonce());

    assert_eq!(result, Err(RelayAuthError::BadRecipientId));
}

#[test]
fn should_reject_15_byte_nonce_when_building_message() {
    let short_nonce = vec![0u8; 15];

    let result = relay_auth_message("abc", &short_nonce);

    assert_eq!(result, Err(RelayAuthError::BadNonceLength));
}

#[test]
fn should_reject_17_byte_nonce_when_building_message() {
    let long_nonce = vec![0u8; 17];

    let result = relay_auth_message("abc", &long_nonce);

    assert_eq!(result, Err(RelayAuthError::BadNonceLength));
}

#[test]
fn should_reject_15_byte_nonce_when_signing() {
    let owner = generate_owner();
    let short_nonce = vec![0u8; 15];

    let result = sign_relay_auth(&owner, "abc", &short_nonce);

    assert_eq!(result, Err(RelayAuthError::BadNonceLength));
}

#[test]
fn should_reject_17_byte_nonce_when_signing() {
    let owner = generate_owner();
    let long_nonce = vec![0u8; 17];

    let result = sign_relay_auth(&owner, "abc", &long_nonce);

    assert_eq!(result, Err(RelayAuthError::BadNonceLength));
}

#[test]
fn should_verify_signature_from_matching_key() {
    let owner = generate_owner();
    let signature = sign_relay_auth(&owner, "abc", &nonce()).expect("signing succeeds");

    let result = verify_relay_auth(
        &owner.identity_key().serialize(),
        "abc",
        &nonce(),
        &signature,
    );

    assert_eq!(result, Ok(()));
}

#[test]
fn should_reject_signature_over_different_recipient_id() {
    let owner = generate_owner();
    let signature = sign_relay_auth(&owner, "abc", &nonce()).expect("signing succeeds");

    let result = verify_relay_auth(
        &owner.identity_key().serialize(),
        "abd",
        &nonce(),
        &signature,
    );

    assert_eq!(result, Err(RelayAuthError::BadSignature));
}

#[test]
fn should_reject_signature_over_different_nonce() {
    let owner = generate_owner();
    let signature = sign_relay_auth(&owner, "abc", &nonce()).expect("signing succeeds");
    let other_nonce = vec![0xffu8; 16];

    let result = verify_relay_auth(
        &owner.identity_key().serialize(),
        "abc",
        &other_nonce,
        &signature,
    );

    assert_eq!(result, Err(RelayAuthError::BadSignature));
}

#[test]
fn should_reject_signature_from_another_key() {
    let owner = generate_owner();
    let attacker = generate_owner();
    let signature = sign_relay_auth(&attacker, "abc", &nonce()).expect("signing succeeds");

    let result = verify_relay_auth(
        &owner.identity_key().serialize(),
        "abc",
        &nonce(),
        &signature,
    );

    assert_eq!(result, Err(RelayAuthError::BadSignature));
}

#[test]
fn should_reject_32_byte_owner_key() {
    let owner = generate_owner();
    let signature = sign_relay_auth(&owner, "abc", &nonce()).expect("signing succeeds");
    let key = owner.identity_key().serialize();

    let result = verify_relay_auth(&key[..32], "abc", &nonce(), &signature);

    assert_eq!(result, Err(RelayAuthError::BadOwnerKey));
}

#[test]
fn should_reject_34_byte_owner_key() {
    let owner = generate_owner();
    let signature = sign_relay_auth(&owner, "abc", &nonce()).expect("signing succeeds");
    let mut key = owner.identity_key().serialize().to_vec();
    key.push(0);

    let result = verify_relay_auth(&key, "abc", &nonce(), &signature);

    assert_eq!(result, Err(RelayAuthError::BadOwnerKey));
}

#[test]
fn should_reject_33_byte_owner_key_with_unknown_type_byte() {
    let owner = generate_owner();
    let signature = sign_relay_auth(&owner, "abc", &nonce()).expect("signing succeeds");
    let mut key = owner.identity_key().serialize().to_vec();
    key[0] = 0x00;

    let result = verify_relay_auth(&key, "abc", &nonce(), &signature);

    assert_eq!(result, Err(RelayAuthError::BadOwnerKey));
}

#[test]
fn should_reject_truncated_signature() {
    let owner = generate_owner();
    let signature = sign_relay_auth(&owner, "abc", &nonce()).expect("signing succeeds");

    let result = verify_relay_auth(
        &owner.identity_key().serialize(),
        "abc",
        &nonce(),
        &signature[..63],
    );

    assert_eq!(result, Err(RelayAuthError::BadSignature));
}

#[test]
fn should_reject_empty_signature() {
    let owner = generate_owner();

    let result = verify_relay_auth(&owner.identity_key().serialize(), "abc", &nonce(), &[]);

    assert_eq!(result, Err(RelayAuthError::BadSignature));
}

#[test]
fn should_reject_signature_without_domain_prefix() {
    let owner = generate_owner();
    let mut unprefixed = Vec::new();
    unprefixed.extend_from_slice(&3u32.to_be_bytes());
    unprefixed.extend_from_slice(b"abc");
    unprefixed.extend_from_slice(&nonce());
    let signature = owner
        .private_key()
        .calculate_signature_for_multipart_message(
            &[&unprefixed],
            &mut rand::rngs::OsRng.unwrap_err(),
        )
        .expect("signing succeeds")
        .into_vec();

    let result = verify_relay_auth(
        &owner.identity_key().serialize(),
        "abc",
        &nonce(),
        &signature,
    );

    assert_eq!(result, Err(RelayAuthError::BadSignature));
}
