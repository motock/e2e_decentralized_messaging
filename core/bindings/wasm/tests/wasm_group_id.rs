//! `derive_group_id`: a group's ID is computed from its creator's key and a salt.
//! Each test asserts one behaviour; error kinds are checked through `WasmError::kind()`.

use core_bindings_wasm::{derive_group_id, generate_identity};

const SALT: [u8; 16] = [0x33; 16];

#[test]
fn should_return_16_bytes() {
    let creator = generate_identity();

    let group_id = derive_group_id(&creator.public_bytes(), &SALT).expect("derive");

    assert_eq!(group_id.len(), 16);
}

#[test]
fn should_return_the_same_id_to_the_creator_and_to_an_invited_device() {
    let creator = generate_identity();
    let at_creator = derive_group_id(&creator.public_bytes(), &SALT).expect("derive");

    let at_invitee = derive_group_id(&creator.public_bytes(), &SALT).expect("derive");

    assert_eq!(at_creator, at_invitee);
}

#[test]
fn should_not_let_another_device_claim_a_creators_group_id() {
    let creator = generate_identity();
    let impostor = generate_identity();
    let real = derive_group_id(&creator.public_bytes(), &SALT).expect("derive");

    let claimed = derive_group_id(&impostor.public_bytes(), &SALT).expect("derive");

    assert_ne!(claimed, real);
}

#[test]
fn should_return_a_different_id_for_another_salt() {
    let creator = generate_identity();
    let first = derive_group_id(&creator.public_bytes(), &SALT).expect("derive");

    let second = derive_group_id(&creator.public_bytes(), &[0x44; 16]).expect("derive");

    assert_ne!(first, second);
}

#[test]
fn should_reject_a_creator_key_of_32_bytes() {
    let creator = generate_identity();

    let error = derive_group_id(&creator.public_bytes()[..32], &SALT)
        .expect_err("a short key must be rejected");

    assert_eq!(error.kind(), "GroupId");
    assert_eq!(error.message(), "BadCreatorKey");
}

#[test]
fn should_reject_the_all_zero_creator_key() {
    let mut creator_key = [0u8; 33];
    creator_key[0] = 0x05;

    let error =
        derive_group_id(&creator_key, &SALT).expect_err("a degenerate key must be rejected");

    assert_eq!(error.message(), "BadCreatorKey");
}

#[test]
fn should_reject_a_salt_of_15_bytes() {
    let creator = generate_identity();

    let error = derive_group_id(&creator.public_bytes(), &SALT[..15])
        .expect_err("a short salt must be rejected");

    assert_eq!(error.kind(), "GroupId");
    assert_eq!(error.message(), "BadSalt");
}

#[test]
fn should_reject_an_empty_salt() {
    let creator = generate_identity();

    let error =
        derive_group_id(&creator.public_bytes(), &[]).expect_err("an empty salt is rejected");

    assert_eq!(error.message(), "BadSalt");
}
