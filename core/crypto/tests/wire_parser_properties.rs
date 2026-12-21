//! Property tests: the byte parsers that take relay-supplied input never panic and never accept
//! garbage.

use crypto::generate_identity_key_pair;
use crypto::message_padding::{pad, unpad, PADDING_BLOCK};
use crypto::prekey::PreKeyBundle;
use crypto::sealed_envelope::{open_envelope, seal_envelope};
use crypto::session::bundle_from_bytes;
use proptest::prelude::*;

proptest! {
    #[test]
    fn should_reject_arbitrary_bytes_as_a_sealed_envelope(bytes in proptest::collection::vec(any::<u8>(), 0..512)) {
        let recipient = generate_identity_key_pair();
        prop_assert!(open_envelope(&recipient, &bytes).is_err());
    }

    #[test]
    fn should_reject_a_sealed_envelope_with_any_single_byte_changed(
        inner in proptest::collection::vec(any::<u8>(), 0..300),
        index in any::<proptest::sample::Index>(),
        flip in 1u8..=255,
    ) {
        let recipient = generate_identity_key_pair();
        let mut sealed = seal_envelope(recipient.identity_key(), &inner).expect("seal");
        let at = index.index(sealed.len());
        sealed[at] ^= flip;
        prop_assert!(open_envelope(&recipient, &sealed).is_err());
    }

    #[test]
    fn should_round_trip_any_inner_message_through_the_sealed_envelope(inner in proptest::collection::vec(any::<u8>(), 0..2048)) {
        let recipient = generate_identity_key_pair();
        let sealed = seal_envelope(recipient.identity_key(), &inner).expect("seal");
        prop_assert_eq!(open_envelope(&recipient, &sealed).expect("open"), inner);
    }

    #[test]
    fn should_round_trip_any_plaintext_through_padding(plaintext in proptest::collection::vec(any::<u8>(), 0..2048)) {
        let padded = pad(&plaintext);
        prop_assert_eq!(padded.len() % PADDING_BLOCK, 0);
        prop_assert_eq!(unpad(&padded), Some(&plaintext[..]));
    }

    #[test]
    fn should_not_panic_unpadding_arbitrary_bytes(bytes in proptest::collection::vec(any::<u8>(), 0..1024)) {
        let _ = unpad(&bytes);
    }

    #[test]
    fn should_not_panic_parsing_arbitrary_bytes_as_a_prekey_bundle(bytes in proptest::collection::vec(any::<u8>(), 0..4096)) {
        let _ = PreKeyBundle::from_bytes(&bytes);
    }

    #[test]
    fn should_not_panic_parsing_arbitrary_bytes_as_a_session_bundle(bytes in proptest::collection::vec(any::<u8>(), 0..4096)) {
        let _ = bundle_from_bytes(&bytes);
    }
}
