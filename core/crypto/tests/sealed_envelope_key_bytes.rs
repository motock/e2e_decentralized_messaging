use crypto::generate_identity_key_pair;
use crypto::sealed_envelope::{open_envelope, seal_envelope_for_key_bytes, SealedEnvelopeError};

#[test]
fn should_open_what_was_sealed_to_serialized_key_bytes() {
    let recipient = generate_identity_key_pair();
    let key_bytes = recipient.identity_key().serialize();
    let sealed = seal_envelope_for_key_bytes(&key_bytes, b"inner").expect("seal");
    assert_eq!(open_envelope(&recipient, &sealed).expect("open"), b"inner");
}

#[test]
fn should_reject_key_bytes_of_the_wrong_length() {
    let result = seal_envelope_for_key_bytes(&[5u8; 32], b"inner");
    assert_eq!(result, Err(SealedEnvelopeError::Malformed));
}

#[test]
fn should_reject_empty_key_bytes() {
    let result = seal_envelope_for_key_bytes(&[], b"inner");
    assert_eq!(result, Err(SealedEnvelopeError::Malformed));
}

#[test]
fn should_reject_key_bytes_with_an_unknown_type_tag() {
    let mut key_bytes = generate_identity_key_pair()
        .identity_key()
        .serialize()
        .to_vec();
    key_bytes[0] = 0xff;
    let result = seal_envelope_for_key_bytes(&key_bytes, b"inner");
    assert_eq!(result, Err(SealedEnvelopeError::Malformed));
}
