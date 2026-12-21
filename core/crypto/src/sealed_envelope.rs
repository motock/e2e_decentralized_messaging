//! Sealed envelope: an outer, recipient-addressed encryption layer for 1:1 envelopes.
//!
//! Wire format (all lengths in bytes):
//!
//! ```text
//! sealed = VERSION(1) || eph_pub(32) || nonce(12) || ciphertext_and_tag
//! ```
//!
//! `VERSION` is `0x01`. `eph_pub` is a fresh X25519 public key generated per call. The key is
//! derived from the ECDH shared secret between `eph_pub` and the recipient's identity key via
//! HKDF-SHA256 with a dedicated salt and `info = eph_pub || recipient_identity_key`, and the
//! payload is ChaCha20-Poly1305 with `aad = VERSION || eph_pub`.
//!
//! The sealed layer has no sender field, by design. Today every 1:1 envelope carries its sender
//! identity hash and type tag in the clear (see `ratchet_session.rs`). Once wrapped, the inner
//! envelope is the only place the sender is named, and the inner libsignal session is what
//! authenticates it. Adding a sender field here would create a second, unauthenticated copy of
//! that claim.
//!
//! This layer provides confidentiality and integrity for its payload against anyone who does not
//! hold the recipient's identity private key. It does not authenticate the sender: anyone can
//! seal to the recipient's public key. It also does not hide the length of the payload; the
//! sealed length is `MIN_SEALED_ENVELOPE_LEN + inner.len()`.

use std::fmt;

use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{ChaCha20Poly1305, KeyInit, Nonce};
use hkdf::Hkdf;
use libsignal_protocol::{IdentityKey, IdentityKeyPair, KeyPair, PublicKey};
use rand::rngs::OsRng;
use rand::{Rng, TryRngCore};
use sha2::Sha256;
use zeroize::Zeroize;

pub const SEALED_ENVELOPE_VERSION: u8 = 0x01;
pub const MIN_SEALED_ENVELOPE_LEN: usize = VERSION_LEN + EPH_PUB_LEN + NONCE_LEN + TAG_LEN;

/// HKDF salt for the sealed envelope. Distinct from the salts in `identity.rs` and
/// `core/transport/src/sealed_sender.rs` so a key derived for one purpose cannot be confused with
/// a key derived for another, even though all of them start from the same kind of ECDH secret.
const SEAL_HKDF_SALT: &[u8] = b"SealedEnvelope-v1";
const KEY_LEN: usize = 32;
const VERSION_LEN: usize = 1;
const EPH_PUB_LEN: usize = 32;
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;

const EPH_PUB_RANGE: std::ops::Range<usize> = VERSION_LEN..VERSION_LEN + EPH_PUB_LEN;
const NONCE_START: usize = VERSION_LEN + EPH_PUB_LEN;
const NONCE_RANGE: std::ops::Range<usize> = NONCE_START..NONCE_START + NONCE_LEN;

/// Errors raised by [`seal_envelope`] and [`open_envelope`]. All variants fail closed: no
/// plaintext is returned on any error path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SealedEnvelopeError {
    /// The input is too short, or its ephemeral key or the agreement derived from it is invalid.
    Malformed,
    /// The first byte is not [`SEALED_ENVELOPE_VERSION`].
    UnsupportedVersion,
    /// The AEAD rejected the ciphertext: wrong recipient, or tampered bytes. These are
    /// intentionally indistinguishable.
    DecryptionFailed,
}

impl fmt::Display for SealedEnvelopeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed => write!(f, "sealed envelope is structurally malformed"),
            Self::UnsupportedVersion => write!(f, "sealed envelope version is not supported"),
            Self::DecryptionFailed => write!(f, "sealed envelope decryption failed"),
        }
    }
}

impl std::error::Error for SealedEnvelopeError {}

/// Seal `inner` to a recipient given as serialized public identity key bytes (33 bytes: the key
/// type tag followed by the key). For callers that hold a peer's key as bytes and no session.
///
/// Returns [`SealedEnvelopeError::Malformed`] if the bytes are not a valid identity key.
pub fn seal_envelope_for_key_bytes(
    recipient_key: &[u8],
    inner: &[u8],
) -> Result<Vec<u8>, SealedEnvelopeError> {
    let recipient =
        IdentityKey::decode(recipient_key).map_err(|_| SealedEnvelopeError::Malformed)?;
    seal_envelope(&recipient, inner)
}

/// Seal `inner` so that only the holder of the private key matching `recipient` can open it.
///
/// Each call uses a fresh ephemeral key and nonce, so sealing the same input twice yields
/// unlinkable outputs.
pub fn seal_envelope(
    recipient: &IdentityKey,
    inner: &[u8],
) -> Result<Vec<u8>, SealedEnvelopeError> {
    let mut rng = OsRng.unwrap_err();
    let eph = KeyPair::generate(&mut rng);
    let eph_pub_bytes = eph.public_key.public_key_bytes();
    let mut nonce_bytes = [0u8; NONCE_LEN];
    rng.fill(&mut nonce_bytes);

    let mut shared = eph
        .private_key
        .calculate_agreement(recipient.public_key())
        .map_err(|_| SealedEnvelopeError::Malformed)?;

    let recipient_bytes = recipient.serialize();
    let mut key = derive_key(&shared, eph_pub_bytes, &recipient_bytes);
    let aad = header(eph_pub_bytes);
    let cipher =
        ChaCha20Poly1305::new_from_slice(&key).expect("ChaCha20-Poly1305 accepts any 32-byte key");
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: inner,
                aad: &aad,
            },
        )
        .map_err(|_| SealedEnvelopeError::DecryptionFailed);

    key.zeroize();
    shared.zeroize();

    let ciphertext = ciphertext?;
    let mut out = Vec::with_capacity(aad.len() + NONCE_LEN + ciphertext.len());
    out.extend_from_slice(&aad);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Open an envelope produced by [`seal_envelope`] for `recipient`.
///
/// Checks run in this order: length, then version, then the ephemeral key and agreement, then
/// the AEAD. Any failure returns an error and no plaintext.
pub fn open_envelope(
    recipient: &IdentityKeyPair,
    sealed: &[u8],
) -> Result<Vec<u8>, SealedEnvelopeError> {
    if sealed.len() < MIN_SEALED_ENVELOPE_LEN {
        return Err(SealedEnvelopeError::Malformed);
    }
    if sealed[0] != SEALED_ENVELOPE_VERSION {
        return Err(SealedEnvelopeError::UnsupportedVersion);
    }
    let eph_pub_bytes = &sealed[EPH_PUB_RANGE];
    let nonce_bytes = &sealed[NONCE_RANGE];
    let ciphertext = &sealed[NONCE_RANGE.end..];

    let eph_pub = PublicKey::from_djb_public_key_bytes(eph_pub_bytes)
        .map_err(|_| SealedEnvelopeError::Malformed)?;
    let mut shared = recipient
        .private_key()
        .calculate_agreement(&eph_pub)
        .map_err(|_| SealedEnvelopeError::Malformed)?;

    let recipient_bytes = recipient.identity_key().serialize();
    let mut key = derive_key(&shared, eph_pub_bytes, &recipient_bytes);
    let aad = header(eph_pub_bytes);
    let cipher =
        ChaCha20Poly1305::new_from_slice(&key).expect("ChaCha20-Poly1305 accepts any 32-byte key");
    let nonce = Nonce::from_slice(nonce_bytes);
    let plaintext = cipher
        .decrypt(
            nonce,
            Payload {
                msg: ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| SealedEnvelopeError::DecryptionFailed);

    key.zeroize();
    shared.zeroize();

    plaintext
}

/// HKDF-SHA256 over the ECDH secret, bound to both the ephemeral key and the recipient's identity
/// key so the derived key is specific to this (ephemeral, recipient) pair.
fn derive_key(shared: &[u8], eph_pub_bytes: &[u8], recipient_bytes: &[u8]) -> [u8; KEY_LEN] {
    let mut info = Vec::with_capacity(EPH_PUB_LEN + recipient_bytes.len());
    info.extend_from_slice(eph_pub_bytes);
    info.extend_from_slice(recipient_bytes);

    let mut key = [0u8; KEY_LEN];
    Hkdf::<Sha256>::new(Some(SEAL_HKDF_SALT), shared)
        .expand(&info, &mut key)
        .expect("32 bytes is within HKDF-SHA256's output limit");
    key
}

/// The version byte and ephemeral key, in wire order. Used as the AEAD associated data so that
/// neither can be changed without failing authentication.
fn header(eph_pub_bytes: &[u8]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(VERSION_LEN + EPH_PUB_LEN);
    aad.push(SEALED_ENVELOPE_VERSION);
    aad.extend_from_slice(eph_pub_bytes);
    aad
}
