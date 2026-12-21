import {
    seal_for_identity,
    open_sealed_for_identity,
    IdentityHandle,
} from '../../../core/bindings/wasm/pkg/index.js';
import type { GroupDeviceRecipient } from './group_recipients';

/**
 * The identity key each device address's copy of a group message is sealed to.
 * The first entry for an address wins, matching `planGroupFanout`.
 */
export function sealingKeysByAddress(
    recipients: ReadonlyArray<GroupDeviceRecipient>,
): Map<string, Uint8Array> {
    const keys = new Map<string, Uint8Array>();
    for (const recipient of recipients) {
        if (!keys.has(recipient.address)) keys.set(recipient.address, recipient.identityKey);
    }
    return keys;
}

/**
 * Seal one group ciphertext for the device at `address`.
 *
 * Throws when no key is known for the address or the key is malformed, so the
 * caller reports that device as failed. An unsealed copy is never returned:
 * it would expose the group roster to the relay.
 */
export function sealGroupCiphertext(
    keys: ReadonlyMap<string, Uint8Array>,
    address: string,
    ciphertext: Uint8Array,
): Uint8Array {
    const key = keys.get(address);
    if (key === undefined) throw new Error('no sealing key for group recipient device');
    return seal_for_identity(key, ciphertext);
}

/**
 * Open the sealed layer of a received group envelope. Returns `null` when the
 * envelope was not sealed to this device, is truncated or was tampered with;
 * the caller discards it and warns. There is no fallback to unsealed bytes.
 */
export function openSealedGroupEnvelope(
    identity: InstanceType<typeof IdentityHandle>,
    envelope: Uint8Array,
): Uint8Array | null {
    try {
        return open_sealed_for_identity(identity, envelope);
    } catch {
        return null;
    }
}
