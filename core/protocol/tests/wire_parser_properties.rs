//! Property tests: the byte parsers that take relay-supplied input never panic.

use crypto::identity::IdentityKeyPair;
use proptest::prelude::*;
use protocol::device_list::SignedDeviceList;
use protocol::fanout::SignedRevocation;
use protocol::group::{GroupMember, GroupSession};

proptest! {
    #[test]
    fn should_not_panic_parsing_arbitrary_bytes_as_a_device_list(bytes in proptest::collection::vec(any::<u8>(), 0..4096)) {
        let _ = SignedDeviceList::from_bytes(&bytes);
    }

    #[test]
    fn should_not_panic_parsing_arbitrary_bytes_as_a_revocation(bytes in proptest::collection::vec(any::<u8>(), 0..512)) {
        let _ = SignedRevocation::from_bytes(&bytes);
    }

    #[test]
    fn should_not_panic_parsing_arbitrary_bytes_as_group_state(bytes in proptest::collection::vec(any::<u8>(), 0..4096)) {
        let _ = GroupSession::from_bytes(&bytes);
    }

    #[test]
    fn should_reject_arbitrary_bytes_as_a_group_message(bytes in proptest::collection::vec(any::<u8>(), 0..2048)) {
        let sender = IdentityKeyPair::generate();
        let member = IdentityKeyPair::generate();
        let group = GroupSession::new(sender.public())
            .add_member(GroupMember::new(member.public()));
        prop_assert!(group.decrypt_as(&member, &bytes).is_err());
    }

    #[test]
    fn should_reject_a_group_message_with_any_single_byte_changed(
        plaintext in proptest::collection::vec(any::<u8>(), 0..300),
        index in any::<proptest::sample::Index>(),
        flip in 1u8..=255,
    ) {
        let sender = IdentityKeyPair::generate();
        let member = IdentityKeyPair::generate();
        let group = GroupSession::new(sender.public())
            .add_member(GroupMember::new(member.public()));
        let mut message = group.encrypt_as(&sender, &plaintext).expect("encrypt");
        let at = index.index(message.len());
        message[at] ^= flip;
        prop_assert!(group.decrypt_as(&member, &message).is_err());
    }

    #[test]
    fn should_not_panic_parsing_group_state_cut_or_changed_at_any_byte(
        cut in any::<proptest::sample::Index>(),
        index in any::<proptest::sample::Index>(),
        flip in any::<u8>(),
    ) {
        let sender = IdentityKeyPair::generate();
        let member = IdentityKeyPair::generate();
        let mut state = GroupSession::new(sender.public())
            .add_member(GroupMember::new(member.public()))
            .to_bytes();
        let at = index.index(state.len());
        state[at] ^= flip;
        state.truncate(cut.index(state.len() + 1));
        let _ = GroupSession::from_bytes(&state);
    }

    #[test]
    fn should_reject_a_group_message_cut_short_at_any_byte(
        plaintext in proptest::collection::vec(any::<u8>(), 0..300),
        cut in any::<proptest::sample::Index>(),
    ) {
        let sender = IdentityKeyPair::generate();
        let member = IdentityKeyPair::generate();
        let group = GroupSession::new(sender.public())
            .add_member(GroupMember::new(member.public()));
        let message = group.encrypt_as(&sender, &plaintext).expect("encrypt");
        let short = &message[..cut.index(message.len())];
        prop_assert!(group.decrypt_as(&member, short).is_err());
    }
}
