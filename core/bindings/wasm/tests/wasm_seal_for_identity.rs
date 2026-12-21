//! `seal_for_identity` / `open_sealed_for_identity`: the sealed layer on its own, with no session.
//! Each test asserts one behaviour; error kinds are checked through `WasmError::kind()`.

use core_bindings_wasm::{
    generate_identity, group_add_member, group_create, group_decrypt, group_encrypt,
    open_sealed_for_identity, seal_for_identity,
};

const MIN_SEALED_LEN: usize = 61;

#[test]
fn should_open_what_was_sealed_to_the_same_identity() {
    let recipient = generate_identity();
    let sealed = seal_for_identity(&recipient.public_bytes(), b"inner bytes").expect("seal");
    let opened = open_sealed_for_identity(&recipient, &sealed).expect("open");
    assert_eq!(opened, b"inner bytes");
}

#[test]
fn should_round_trip_an_empty_inner_message() {
    let recipient = generate_identity();
    let sealed = seal_for_identity(&recipient.public_bytes(), b"").expect("seal");
    assert_eq!(
        open_sealed_for_identity(&recipient, &sealed).expect("open"),
        b""
    );
}

#[test]
fn should_add_a_fixed_overhead_to_the_inner_length() {
    let recipient = generate_identity();
    let sealed = seal_for_identity(&recipient.public_bytes(), &[7u8; 100]).expect("seal");
    assert_eq!(sealed.len(), MIN_SEALED_LEN + 100);
}

#[test]
fn should_produce_different_bytes_each_time_for_the_same_input() {
    let recipient = generate_identity();
    let first = seal_for_identity(&recipient.public_bytes(), b"same").expect("seal");
    let second = seal_for_identity(&recipient.public_bytes(), b"same").expect("seal");
    assert_ne!(first, second);
}

#[test]
fn should_not_contain_the_recipient_key_in_the_sealed_bytes() {
    let recipient = generate_identity();
    let key = recipient.public_bytes();
    let sealed = seal_for_identity(&key, b"inner").expect("seal");
    assert!(!sealed
        .windows(key.len())
        .any(|window| window == key.as_slice()));
}

#[test]
fn should_hide_a_group_message_roster_inside_the_sealed_bytes() {
    let sender = generate_identity();
    let member = generate_identity();
    let group = group_add_member(&group_create(&sender), &member.public_bytes());
    let group_message = group_encrypt(&group, &sender, b"hello group").expect("group encrypt");
    let member_key = member.public_bytes();
    let sealed = seal_for_identity(&member_key, &group_message).expect("seal");
    assert!(!sealed
        .windows(member_key.len())
        .any(|window| window == member_key.as_slice()));
}

#[test]
fn should_decrypt_a_group_message_after_opening_the_sealed_layer() {
    let sender = generate_identity();
    let member = generate_identity();
    let group = group_add_member(&group_create(&sender), &member.public_bytes());
    let group_message = group_encrypt(&group, &sender, b"hello group").expect("group encrypt");
    let sealed = seal_for_identity(&member.public_bytes(), &group_message).expect("seal");
    let inner = open_sealed_for_identity(&member, &sealed).expect("open");
    assert_eq!(
        group_decrypt(&group, &member, &inner).expect("group decrypt"),
        b"hello group"
    );
}

#[test]
fn should_reject_opening_with_a_different_identity() {
    let recipient = generate_identity();
    let other = generate_identity();
    let sealed = seal_for_identity(&recipient.public_bytes(), b"inner").expect("seal");
    let error = open_sealed_for_identity(&other, &sealed).expect_err("must fail");
    assert_eq!(
        (error.kind(), error.message()),
        ("Sealed".to_string(), "Seal".to_string())
    );
}

#[test]
fn should_reject_a_tampered_sealed_envelope() {
    let recipient = generate_identity();
    let mut sealed = seal_for_identity(&recipient.public_bytes(), b"inner").expect("seal");
    let last = sealed.len() - 1;
    sealed[last] ^= 0x01;
    let error = open_sealed_for_identity(&recipient, &sealed).expect_err("must fail");
    assert_eq!(error.kind(), "Sealed");
}

#[test]
fn should_reject_a_truncated_sealed_envelope() {
    let recipient = generate_identity();
    let sealed = seal_for_identity(&recipient.public_bytes(), b"inner").expect("seal");
    let error =
        open_sealed_for_identity(&recipient, &sealed[..MIN_SEALED_LEN - 1]).expect_err("must fail");
    assert_eq!(error.kind(), "Sealed");
}

#[test]
fn should_reject_empty_input_when_opening() {
    let recipient = generate_identity();
    let error = open_sealed_for_identity(&recipient, &[]).expect_err("must fail");
    assert_eq!(error.kind(), "Sealed");
}

#[test]
fn should_reject_an_unsealed_group_message_when_opening() {
    let sender = generate_identity();
    let member = generate_identity();
    let group = group_add_member(&group_create(&sender), &member.public_bytes());
    let group_message = group_encrypt(&group, &sender, b"hello group").expect("group encrypt");
    let error = open_sealed_for_identity(&member, &group_message).expect_err("must fail");
    assert_eq!(error.kind(), "Sealed");
}

#[test]
fn should_reject_a_recipient_key_of_the_wrong_length() {
    let error = seal_for_identity(&[5u8; 32], b"inner").expect_err("must fail");
    assert_eq!(
        (error.kind(), error.message()),
        ("Sealed".to_string(), "Seal".to_string())
    );
}

#[test]
fn should_reject_an_empty_recipient_key() {
    let error = seal_for_identity(&[], b"inner").expect_err("must fail");
    assert_eq!(error.kind(), "Sealed");
}
