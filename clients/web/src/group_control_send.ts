/**
 * Sending a group control message (an invitation, or an answer to one) to one
 * person, as an ordinary sealed 1:1 message.
 *
 * Each control message travels in a 1:1 session opened for it from the
 * recipient's published key bundle, and nothing about that session is kept.
 * A control message is rare and must not disturb the session a conversation
 * with the same person uses, whose state is stored and advanced elsewhere; a
 * fresh session shares no key material with it. The receiver reads either
 * kind with its one receiver session.
 *
 * The recipient ID is the base64 of the recipient's identity key, so the
 * bundle the relay returns is checked against it before anything is
 * encrypted: a relay cannot redirect an invitation to a key of its choosing.
 * The message reaches the recipient's primary device only.
 */

import {
    bundle_identity_key_bytes,
    encrypt_message_sealed,
    establish_session_from_bundle,
    type IdentityHandle,
} from '../../../core/bindings/wasm/pkg/index.js';
import { encodeGroupControl, type GroupControl } from './group_control';
import { recipientIdToPublicBytes } from './identity';

/** What sending a control message needs from the relay connection. */
export interface GroupControlTransport {
    lookupPrekey(recipientId: string): Promise<Uint8Array>;
    sendEnvelope(recipientId: string, envelope: Uint8Array): Promise<void>;
}

function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
    return a.length === b.length && a.every((byte, i) => byte === b[i]);
}

/**
 * Send `control` to `recipientId`. Rejects, having sent nothing, when the
 * message or the recipient ID is malformed, the recipient has no published
 * bundle, the bundle is not the recipient's, or the session cannot be opened.
 * The errors carry fixed text: never key or message bytes.
 */
export async function sendGroupControl(
    identity: InstanceType<typeof IdentityHandle>,
    recipientId: string,
    control: GroupControl,
    transport: GroupControlTransport,
): Promise<void> {
    const plaintext = encodeGroupControl(control);
    const recipientKey = recipientIdToPublicBytes(recipientId);
    if (recipientKey === null) throw new Error('not a recipient ID');

    const bundle = await transport.lookupPrekey(recipientId);
    let bundleKey: Uint8Array;
    try {
        bundleKey = bundle_identity_key_bytes(bundle);
    } catch {
        throw new Error('the recipient has no usable key bundle');
    }
    if (!sameBytes(bundleKey, recipientKey)) {
        throw new Error('the relay returned a key that does not belong to this recipient ID');
    }

    let envelope: Uint8Array;
    try {
        // Establishing verifies the bundle's signatures against its identity
        // key, which was just checked to be the recipient's.
        const session = establish_session_from_bundle(identity, bundle);
        envelope = encrypt_message_sealed(session, plaintext);
    } catch {
        throw new Error('the recipient has no usable key bundle');
    }
    await transport.sendEnvelope(recipientId, envelope);
}
