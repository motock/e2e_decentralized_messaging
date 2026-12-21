use crypto::message_padding::{pad, unpad, PADDING_BLOCK};

#[test]
fn should_pad_empty_plaintext_to_one_block() {
    assert_eq!(pad(b"").len(), PADDING_BLOCK);
}

#[test]
fn should_pad_255_bytes_to_one_block() {
    assert_eq!(pad(&[0u8; 255]).len(), 256);
}

#[test]
fn should_pad_256_bytes_to_two_blocks() {
    assert_eq!(pad(&[0u8; 256]).len(), 512);
}

#[test]
fn should_round_trip_empty_plaintext() {
    assert_eq!(unpad(&pad(b"")), Some(&[][..]));
}

#[test]
fn should_round_trip_plaintext_ending_in_zero_bytes() {
    let plaintext = [1u8, 2, 0, 0, 0];
    assert_eq!(unpad(&pad(&plaintext)), Some(&plaintext[..]));
}

#[test]
fn should_round_trip_plaintext_ending_in_marker_byte() {
    let plaintext = [9u8, 0x80];
    assert_eq!(unpad(&pad(&plaintext)), Some(&plaintext[..]));
}

#[test]
fn should_round_trip_plaintext_of_exactly_one_block() {
    let plaintext = [5u8; 255];
    assert_eq!(unpad(&pad(&plaintext)), Some(&plaintext[..]));
}

#[test]
fn should_reject_empty_input() {
    assert_eq!(unpad(&[]), None);
}

#[test]
fn should_reject_length_that_is_not_a_multiple_of_the_block() {
    let mut input = vec![0u8; 255];
    input[254] = 0x80;
    assert_eq!(unpad(&input), None);
}

#[test]
fn should_reject_all_zero_block() {
    assert_eq!(unpad(&[0u8; 256]), None);
}

#[test]
fn should_reject_block_whose_last_nonzero_byte_is_not_the_marker() {
    let mut input = [0u8; 256];
    input[0] = 0x01;
    assert_eq!(unpad(&input), None);
}
