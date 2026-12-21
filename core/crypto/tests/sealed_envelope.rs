use crypto::generate_identity_key_pair;
use crypto::sealed_envelope::{
    open_envelope, seal_envelope, SealedEnvelopeError, MIN_SEALED_ENVELOPE_LEN,
    SEALED_ENVELOPE_VERSION,
};

const EPH_PUB_OFFSET: usize = 1;
const NONCE_OFFSET: usize = 1 + 32;

#[test]
fn should_round_trip_inner_envelope() {
    let recipient = generate_identity_key_pair();
    let inner = b"sender-hash||type-tag||ciphertext".to_vec();

    let sealed = seal_envelope(recipient.identity_key(), &inner).expect("seals");
    let opened = open_envelope(&recipient, &sealed).expect("opens");

    assert_eq!(opened, inner);
}

#[test]
fn should_round_trip_empty_inner_envelope() {
    let recipient = generate_identity_key_pair();

    let sealed = seal_envelope(recipient.identity_key(), &[]).expect("seals");
    let opened = open_envelope(&recipient, &sealed).expect("opens");

    assert_eq!(sealed.len(), MIN_SEALED_ENVELOPE_LEN);
    assert!(opened.is_empty());
}

#[test]
fn should_start_with_version_byte() {
    let recipient = generate_identity_key_pair();

    let sealed = seal_envelope(recipient.identity_key(), b"payload").expect("seals");

    assert_eq!(sealed[0], SEALED_ENVELOPE_VERSION);
    assert_eq!(SEALED_ENVELOPE_VERSION, 0x01);
}

#[test]
fn should_produce_different_bytes_for_same_input() {
    let recipient = generate_identity_key_pair();

    let first = seal_envelope(recipient.identity_key(), b"payload").expect("seals");
    let second = seal_envelope(recipient.identity_key(), b"payload").expect("seals");

    assert_ne!(first, second);
}

#[test]
fn should_not_contain_inner_bytes_in_sealed_output() {
    let recipient = generate_identity_key_pair();
    let inner = [0xABu8; 64];

    let sealed = seal_envelope(recipient.identity_key(), &inner).expect("seals");

    assert!(
        !sealed
            .windows(16)
            .any(|window| window.iter().all(|&b| b == 0xAB)),
        "sealed output must not contain a 16-byte run of the plaintext"
    );
}

#[test]
fn should_reject_wrong_recipient() {
    let recipient = generate_identity_key_pair();
    let attacker = generate_identity_key_pair();
    let sealed = seal_envelope(recipient.identity_key(), b"payload").expect("seals");

    let result = open_envelope(&attacker, &sealed);

    assert_eq!(result, Err(SealedEnvelopeError::DecryptionFailed));
}

#[test]
fn should_reject_flipped_ciphertext_bit() {
    let recipient = generate_identity_key_pair();
    let mut sealed = seal_envelope(recipient.identity_key(), b"payload").expect("seals");
    let last = sealed.len() - 1;
    sealed[last] ^= 0x01;

    let result = open_envelope(&recipient, &sealed);

    assert_eq!(result, Err(SealedEnvelopeError::DecryptionFailed));
}

#[test]
fn should_reject_flipped_ephemeral_key_bit() {
    let recipient = generate_identity_key_pair();
    let mut sealed = seal_envelope(recipient.identity_key(), b"payload").expect("seals");
    sealed[EPH_PUB_OFFSET] ^= 0x01;

    let result = open_envelope(&recipient, &sealed);

    assert!(
        matches!(
            result,
            Err(SealedEnvelopeError::DecryptionFailed) | Err(SealedEnvelopeError::Malformed)
        ),
        "expected a failure, got {result:?}"
    );
}

#[test]
fn should_reject_flipped_nonce_bit() {
    let recipient = generate_identity_key_pair();
    let mut sealed = seal_envelope(recipient.identity_key(), b"payload").expect("seals");
    sealed[NONCE_OFFSET] ^= 0x01;

    let result = open_envelope(&recipient, &sealed);

    assert_eq!(result, Err(SealedEnvelopeError::DecryptionFailed));
}

#[test]
fn should_reject_unknown_version_byte() {
    let recipient = generate_identity_key_pair();
    let mut sealed = seal_envelope(recipient.identity_key(), b"payload").expect("seals");
    sealed[0] = 0x02;

    let result = open_envelope(&recipient, &sealed);

    assert_eq!(result, Err(SealedEnvelopeError::UnsupportedVersion));
}

#[test]
fn should_reject_input_shorter_than_minimum() {
    let recipient = generate_identity_key_pair();
    let sealed = seal_envelope(recipient.identity_key(), b"payload").expect("seals");
    let truncated = &sealed[..MIN_SEALED_ENVELOPE_LEN - 1];

    let result = open_envelope(&recipient, truncated);

    assert_eq!(result, Err(SealedEnvelopeError::Malformed));
}

#[test]
fn should_reject_empty_input() {
    let recipient = generate_identity_key_pair();

    let result = open_envelope(&recipient, &[]);

    assert_eq!(result, Err(SealedEnvelopeError::Malformed));
}

#[test]
fn should_reject_legacy_unsealed_envelope() {
    let recipient = generate_identity_key_pair();
    // Shaped like a pre-sealing envelope: a 33-byte sender identity hash starting with 0x00,
    // then type tag and ciphertext. It must not be accepted as a sealed envelope.
    let mut legacy = vec![0x00u8; 33];
    legacy.extend_from_slice(&[0x42u8; 40]);

    let result = open_envelope(&recipient, &legacy);

    assert!(result.is_err());
}
