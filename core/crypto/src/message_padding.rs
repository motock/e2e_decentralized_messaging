//! Length padding for sealed 1:1 messages.
//!
//! A sealed envelope hides who sent a message but not how long it is. Padding the plaintext
//! before it enters the ratchet makes every message in the same size bucket produce a sealed
//! envelope of the same length, so a relay cannot tell a one-word reply from a short paragraph.
//!
//! Format: `plaintext || 0x80 || 0x00...`, extended to the next multiple of
//! [`PADDING_BLOCK`] bytes. The marker byte is always present, so an empty plaintext and a
//! plaintext that already ends in zero bytes both round-trip exactly.

/// Padded plaintext lengths are always a non-zero multiple of this many bytes.
pub const PADDING_BLOCK: usize = 256;

const MARKER: u8 = 0x80;

/// Pad `plaintext` to the next multiple of [`PADDING_BLOCK`], leaving room for the marker byte.
pub fn pad(plaintext: &[u8]) -> Vec<u8> {
    let padded_len = (plaintext.len() / PADDING_BLOCK + 1) * PADDING_BLOCK;
    let mut padded = Vec::with_capacity(padded_len);
    padded.extend_from_slice(plaintext);
    padded.push(MARKER);
    padded.resize(padded_len, 0);
    padded
}

/// Remove the padding added by [`pad`]. Returns `None` if `padded` is not a non-zero multiple of
/// [`PADDING_BLOCK`] or carries no marker byte before its trailing zeros.
pub fn unpad(padded: &[u8]) -> Option<&[u8]> {
    if padded.is_empty() || !padded.len().is_multiple_of(PADDING_BLOCK) {
        return None;
    }
    let marker_at = padded.iter().rposition(|&byte| byte != 0)?;
    if padded[marker_at] != MARKER {
        return None;
    }
    Some(&padded[..marker_at])
}
