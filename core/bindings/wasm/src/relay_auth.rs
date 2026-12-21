//! WASM-facing relay mailbox authentication: sign a relay challenge with the owner's identity.
//!
//! The relay issues a challenge nonce per connection; to claim a mailbox the browser client
//! signs `b"e2e:relay-auth:v1" || u32_be(len(recipient_id)) || recipient_id || nonce` with the
//! owner's XEdDSA identity key and sends the 64-byte signature back. The domain tag and the
//! length prefix keep a signature for one mailbox from being replayed against another, and
//! binding the fresh nonce prevents replay of an old signature on a new connection.
//!
//! The browser holds only the serialized private identity bytes, so the binding takes bytes
//! and returns bytes: no `libsignal` type crosses the WASM boundary, and every error path
//! surfaces as a structured [`WasmError`], never a panic.

use wasm_bindgen::prelude::*;

use crypto::identity::IdentityKeyPair;

use crate::WasmError;

/// The `WasmError::kind` every failure from this module carries.
const KIND: &str = "RelayAuth";

/// Sign a relay-auth challenge for `recipient_id` with the owner's identity key.
///
/// `private_bytes` is the libsignal `IdentityKeyPairStructure` protobuf produced by
/// `IdentityHandle::private_bytes` — the same form [`identity_from_bytes`](crate::identity_from_bytes)
/// accepts. `nonce` is the 16 raw challenge bytes (not their hex form).
///
/// Returns the 64-byte XEdDSA signature.
///
/// # Errors
///
/// Returns `WasmError` with `kind = "RelayAuth"` and message `BadPrivateKey` if the private
/// bytes are malformed. Returns the same kind with the `RelayAuthError` variant name as the
/// message for a bad recipient id (`BadRecipientId`) or a nonce that is not 16 bytes
/// (`BadNonceLength`). Never panics.
#[wasm_bindgen]
pub fn sign_relay_auth(
    private_bytes: &[u8],
    recipient_id: &str,
    nonce: &[u8],
) -> Result<Vec<u8>, WasmError> {
    let keypair = IdentityKeyPair::from_bytes(private_bytes)
        .map_err(|_| WasmError::new(KIND, "BadPrivateKey"))?;
    protocol::relay_auth::sign_relay_auth(keypair.as_libsignal(), recipient_id, nonce)
        .map_err(|e| WasmError::new(KIND, &format!("{e:?}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use protocol::relay_auth::verify_relay_auth;

    const RECIPIENT_ID: &str = "abc";

    /// Challenge nonce 0x00..=0x0f, the golden-vector nonce shared with the relay.
    fn nonce() -> Vec<u8> {
        (0u8..16).collect()
    }

    /// The libsignal `IdentityKeyPairStructure` protobuf bytes for `keypair` — the same
    /// form `IdentityHandle::private_bytes` returns and `sign_relay_auth` accepts.
    fn private_bytes(keypair: &IdentityKeyPair) -> Vec<u8> {
        keypair.as_libsignal().serialize().to_vec()
    }

    #[test]
    fn should_produce_signature_that_verifies() {
        let keypair = IdentityKeyPair::generate();
        let public = keypair.public().to_bytes();

        let signature = sign_relay_auth(&private_bytes(&keypair), RECIPIENT_ID, &nonce())
            .expect("signing with a valid key must succeed");

        assert_eq!(signature.len(), 64);
        assert_eq!(
            verify_relay_auth(&public, RECIPIENT_ID, &nonce(), &signature),
            Ok(())
        );
    }

    #[test]
    fn should_not_verify_for_other_recipient_id() {
        let keypair = IdentityKeyPair::generate();
        let public = keypair.public().to_bytes();
        let signature = sign_relay_auth(&private_bytes(&keypair), RECIPIENT_ID, &nonce())
            .expect("signing with a valid key must succeed");

        let result = verify_relay_auth(&public, "abd", &nonce(), &signature);

        assert_eq!(
            result,
            Err(protocol::relay_auth::RelayAuthError::BadSignature)
        );
    }

    #[test]
    fn should_reject_malformed_private_bytes() {
        let error = sign_relay_auth(&[1, 2, 3], RECIPIENT_ID, &nonce())
            .expect_err("malformed private bytes must be rejected");

        assert_eq!(error.kind(), "RelayAuth");
        assert_eq!(error.message(), "BadPrivateKey");
    }

    #[test]
    fn should_reject_15_byte_nonce() {
        let keypair = IdentityKeyPair::generate();
        let short_nonce = vec![0u8; 15];

        let error = sign_relay_auth(&private_bytes(&keypair), RECIPIENT_ID, &short_nonce)
            .expect_err("a nonce that is not 16 bytes must be rejected");

        assert_eq!(error.kind(), "RelayAuth");
        assert_eq!(error.message(), "BadNonceLength");
    }

    #[test]
    fn should_reject_empty_recipient_id() {
        let keypair = IdentityKeyPair::generate();

        let error = sign_relay_auth(&private_bytes(&keypair), "", &nonce())
            .expect_err("an empty recipient id must be rejected");

        assert_eq!(error.kind(), "RelayAuth");
        assert_eq!(error.message(), "BadRecipientId");
    }
}
