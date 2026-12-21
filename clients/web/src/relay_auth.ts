//! Relay mailbox-auth signer (RELAY-AUTH-6).
//!
//! The relay only hands a mailbox's owner-only ops (`pickup_envelope`,
//! `publish_prekey`, `publish_discovery`) to a connection that has proved
//! ownership of the mailbox's identity key. `relayAuthSignerFor` builds the
//! proof from the persisted identity: the public key the relay verifies
//! against, and an XEdDSA signature over the relay's challenge nonce.
//!
//! The private key never leaves the WASM boundary except as the serialized
//! bytes `sign_relay_auth` consumes; it is never logged or copied into an
//! error message.

import * as wasm from '../../../core/bindings/wasm/pkg/index.js';
import { ensureWasmInit } from './wasm_init';
import type { IdentityHandleLike } from './identity';

/** The proof a relay `authenticate` op carries. */
export interface RelayAuthProof {
    /** The 33-byte serialized libsignal `IdentityKey` (the owner's public key). */
    ownerKey: Uint8Array;
    /** The 64-byte XEdDSA signature over the relay-auth message. */
    signature: Uint8Array;
}

/**
 * Sign the relay's challenge `nonce` (16 raw bytes) for `recipientId`.
 * Built lazily per call so the identity may load after the transport is constructed.
 */
export type RelayAuthSigner = (recipientId: string, nonce: Uint8Array) => Promise<RelayAuthProof>;

/**
 * The relay-auth binding this module uses.
 *
 * Declared locally, like `discovery.ts`, so the ambient fallback declarations
 * stay untouched. It is read only inside the signer, never at module load:
 * tests that mock the WASM package without this export must not throw on import.
 */
interface RelayAuthBindings {
    sign_relay_auth(privateBytes: Uint8Array, recipientId: string, nonce: Uint8Array): Uint8Array;
}

const relayAuthWasm = wasm as unknown as RelayAuthBindings;

/** Build a `RelayAuthSigner` backed by the identity `handle`. */
export function relayAuthSignerFor(handle: IdentityHandleLike): RelayAuthSigner {
    return async (recipientId, nonce) => {
        await ensureWasmInit();
        return {
            ownerKey: handle.public_bytes(),
            signature: relayAuthWasm.sign_relay_auth(handle.private_bytes(), recipientId, nonce),
        };
    };
}
