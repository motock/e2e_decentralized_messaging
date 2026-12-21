//! Sealed per-device fan-out — each envelope is sealed to its device's identity key.
//!
//! Anchors SEAL-3: `FanoutSession::encrypt_to_all_sealed` emits one sealed envelope per linked
//! device, and only that device's receiver session can open it. The sender identity hash must
//! not appear in any sealed envelope, and a sealed envelope must not pass the plain ratchet
//! decrypt.

use crypto::{
    generate_identity_key_pair, DoubleRatchetSession, IdentityKeyPair, IdentityKeyPairExt,
    SealedSessionError,
};
use libsignal_protocol::{IdentityKey, PreKeyBundle};
use protocol::fanout::{Ciphertext, DeviceId, FanoutSession};

const PLAINTEXT: &[u8] = b"sealed to every device";

/// One linked device: its identity and the receiver session that opens its envelopes. The
/// receiver is kept so the test can decrypt; the sender only ever sees its public bundle.
struct LinkedDevice {
    identity: IdentityKeyPair,
    receiver: DoubleRatchetSession,
}

fn linked_device() -> LinkedDevice {
    let identity = generate_identity_key_pair();
    let receiver =
        futures_executor::block_on(DoubleRatchetSession::new_bob(&identity)).expect("new_bob");
    LinkedDevice { identity, receiver }
}

/// A sender-side fan-out to `count` freshly linked devices numbered `1..=count`, together with
/// the receiver side of each device.
fn fanout_with_devices(sender: &IdentityKeyPair, count: u32) -> (FanoutSession, Vec<LinkedDevice>) {
    let devices: Vec<LinkedDevice> = (0..count).map(|_| linked_device()).collect();
    let entries: Vec<(DeviceId, IdentityKey, PreKeyBundle)> = devices
        .iter()
        .enumerate()
        .map(|(index, device)| {
            let bundle = device.receiver.publish_bundle().expect("publish_bundle");
            (
                DeviceId(index as u32 + 1),
                *device.identity.identity_key(),
                bundle,
            )
        })
        .collect();
    let fanout =
        FanoutSession::establish_from_bundles(sender, &entries).expect("establish_from_bundles");
    (fanout, devices)
}

fn open_sealed(
    device: &mut LinkedDevice,
    ciphertext: &Ciphertext,
) -> Result<Vec<u8>, SealedSessionError> {
    futures_executor::block_on(device.receiver.decrypt_sealed(&ciphertext.envelope))
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

#[test]
fn should_emit_one_sealed_envelope_per_device() {
    let sender = generate_identity_key_pair();
    let (mut fanout, _devices) = fanout_with_devices(&sender, 3);

    let ciphertexts = fanout
        .encrypt_to_all_sealed(PLAINTEXT)
        .expect("encrypt_to_all_sealed");

    assert_eq!(
        ciphertexts.iter().map(|c| c.device).collect::<Vec<_>>(),
        vec![DeviceId(1), DeviceId(2), DeviceId(3)]
    );
}

#[test]
fn should_let_each_device_decrypt_its_own_sealed_envelope() {
    let sender = generate_identity_key_pair();
    let (mut fanout, mut devices) = fanout_with_devices(&sender, 2);
    let ciphertexts = fanout
        .encrypt_to_all_sealed(PLAINTEXT)
        .expect("encrypt_to_all_sealed");

    let first = open_sealed(&mut devices[0], &ciphertexts[0]).expect("device 1 opens its own");
    let second = open_sealed(&mut devices[1], &ciphertexts[1]).expect("device 2 opens its own");

    assert_eq!(first, PLAINTEXT);
    assert_eq!(second, PLAINTEXT);
}

#[test]
fn should_not_let_a_device_open_another_devices_sealed_envelope() {
    let sender = generate_identity_key_pair();
    let (mut fanout, mut devices) = fanout_with_devices(&sender, 2);
    let ciphertexts = fanout
        .encrypt_to_all_sealed(PLAINTEXT)
        .expect("encrypt_to_all_sealed");

    let result = open_sealed(&mut devices[1], &ciphertexts[0]);

    assert!(
        matches!(result, Err(SealedSessionError::Seal(_))),
        "device 2 must not open device 1's sealed envelope, got {result:?}"
    );
}

#[test]
fn should_not_expose_sender_identity_hash_in_any_sealed_envelope() {
    let sender = generate_identity_key_pair();
    let sender_hash = sender.identity_hash();
    let (mut fanout, _devices) = fanout_with_devices(&sender, 2);

    let ciphertexts = fanout
        .encrypt_to_all_sealed(PLAINTEXT)
        .expect("encrypt_to_all_sealed");

    assert!(
        ciphertexts
            .iter()
            .all(|c| !contains_subslice(&c.envelope, &sender_hash)),
        "a sealed envelope carried the sender identity hash in the clear"
    );
}

#[test]
fn should_emit_nothing_for_removed_device() {
    let sender = generate_identity_key_pair();
    let (mut fanout, _devices) = fanout_with_devices(&sender, 2);
    fanout.remove_device(DeviceId(1)).expect("remove_device");

    let ciphertexts = fanout
        .encrypt_to_all_sealed(PLAINTEXT)
        .expect("encrypt_to_all_sealed");

    assert_eq!(
        ciphertexts.iter().map(|c| c.device).collect::<Vec<_>>(),
        vec![DeviceId(2)]
    );
}

#[test]
fn should_reject_sealed_envelope_in_plain_decrypt() {
    let sender = generate_identity_key_pair();
    let (mut fanout, mut devices) = fanout_with_devices(&sender, 1);
    let ciphertexts = fanout
        .encrypt_to_all_sealed(PLAINTEXT)
        .expect("encrypt_to_all_sealed");

    let result = futures_executor::block_on(devices[0].receiver.decrypt(&ciphertexts[0].envelope));

    assert!(
        result.is_err(),
        "a sealed envelope must not pass the plain ratchet decrypt"
    );
}
