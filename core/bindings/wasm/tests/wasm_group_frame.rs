//! `sign_group_frame` / `verify_group_frame`: a group message names and proves its sender.
//! Each test asserts one behaviour; error kinds are checked through `WasmError::kind()`.

use core_bindings_wasm::{
    generate_identity, group_add_member, group_create, group_decrypt, group_encrypt,
    sign_group_frame, verify_group_frame,
};

const GROUP_ID: [u8; 16] = [0x11; 16];
const OTHER_GROUP_ID: [u8; 16] = [0x22; 16];
const CIPHERTEXT: &[u8] = b"group ciphertext bytes";

#[test]
fn should_verify_what_the_named_sender_signed() {
    let sender = generate_identity();
    let signature = sign_group_frame(&sender, &GROUP_ID, CIPHERTEXT).expect("sign");

    let result = verify_group_frame(&sender.public_bytes(), &GROUP_ID, CIPHERTEXT, &signature);

    assert!(result.is_ok());
}

#[test]
fn should_return_a_64_byte_signature() {
    let sender = generate_identity();

    let signature = sign_group_frame(&sender, &GROUP_ID, CIPHERTEXT).expect("sign");

    assert_eq!(signature.len(), 64);
}

#[test]
fn should_reject_a_frame_attributed_to_another_member() {
    let sender = generate_identity();
    let other_member = generate_identity();
    let signature = sign_group_frame(&sender, &GROUP_ID, CIPHERTEXT).expect("sign");

    let error = verify_group_frame(
        &other_member.public_bytes(),
        &GROUP_ID,
        CIPHERTEXT,
        &signature,
    )
    .expect_err("another member's key must not verify");

    assert_eq!(error.kind(), "GroupFrame");
    assert_eq!(error.message(), "BadSignature");
}

#[test]
fn should_reject_a_frame_moved_to_another_group() {
    let sender = generate_identity();
    let signature = sign_group_frame(&sender, &GROUP_ID, CIPHERTEXT).expect("sign");

    let error = verify_group_frame(
        &sender.public_bytes(),
        &OTHER_GROUP_ID,
        CIPHERTEXT,
        &signature,
    )
    .expect_err("another group must not verify");

    assert_eq!(error.message(), "BadSignature");
}

#[test]
fn should_reject_a_changed_ciphertext() {
    let sender = generate_identity();
    let signature = sign_group_frame(&sender, &GROUP_ID, CIPHERTEXT).expect("sign");
    let mut changed = CIPHERTEXT.to_vec();
    changed[3] ^= 0x01;

    let error = verify_group_frame(&sender.public_bytes(), &GROUP_ID, &changed, &signature)
        .expect_err("a changed ciphertext must not verify");

    assert_eq!(error.message(), "BadSignature");
}

#[test]
fn should_reject_a_signature_of_63_bytes() {
    let sender = generate_identity();
    let signature = sign_group_frame(&sender, &GROUP_ID, CIPHERTEXT).expect("sign");

    let error = verify_group_frame(
        &sender.public_bytes(),
        &GROUP_ID,
        CIPHERTEXT,
        &signature[..63],
    )
    .expect_err("a short signature must not verify");

    assert_eq!(error.message(), "BadSignature");
}

#[test]
fn should_reject_a_sender_key_of_32_bytes() {
    let sender = generate_identity();
    let signature = sign_group_frame(&sender, &GROUP_ID, CIPHERTEXT).expect("sign");

    let error = verify_group_frame(
        &sender.public_bytes()[..32],
        &GROUP_ID,
        CIPHERTEXT,
        &signature,
    )
    .expect_err("a short key must be rejected");

    assert_eq!(error.kind(), "GroupFrame");
    assert_eq!(error.message(), "BadSenderKey");
}

#[test]
fn should_refuse_to_sign_for_a_group_id_of_15_bytes() {
    let sender = generate_identity();

    let error = sign_group_frame(&sender, &[0x11; 15], CIPHERTEXT)
        .expect_err("a short group id must be rejected");

    assert_eq!(error.kind(), "GroupFrame");
    assert_eq!(error.message(), "BadGroupId");
}

#[test]
fn should_refuse_to_sign_an_empty_ciphertext() {
    let sender = generate_identity();

    let error =
        sign_group_frame(&sender, &GROUP_ID, &[]).expect_err("an empty ciphertext is rejected");

    assert_eq!(error.message(), "EmptyCiphertext");
}

#[test]
fn should_reject_an_outsiders_forged_group_ciphertext_attributed_to_a_member() {
    // The gap this closes: an outsider can build a group ciphertext the members can decrypt,
    // using only their public keys. It decrypts, but it cannot carry a member's signature.
    let alice = generate_identity();
    let carol = generate_identity();
    let mallory = generate_identity();
    let forged_group = group_add_member(&group_create(&mallory), &carol.public_bytes());
    let forged = group_encrypt(&forged_group, &mallory, b"forged as alice").expect("encrypt");
    // Carol decrypts it with her own, unrelated group handle.
    let carols_group = group_add_member(&group_create(&carol), &alice.public_bytes());
    let decrypted = group_decrypt(&carols_group, &carol, &forged).expect("decrypts");
    assert_eq!(decrypted, b"forged as alice");
    let mallorys_signature = sign_group_frame(&mallory, &GROUP_ID, &forged).expect("sign");

    let error = verify_group_frame(
        &alice.public_bytes(),
        &GROUP_ID,
        &forged,
        &mallorys_signature,
    )
    .expect_err("the forgery must not verify as alice");

    assert_eq!(error.message(), "BadSignature");
}
