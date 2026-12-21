/**
 * Per-device sealing of group ciphertexts (HARD-5).
 *
 * The group ciphertext is sealed separately to each recipient device's identity
 * key before it is sent, and the sealed layer is opened before anything reads
 * the bytes. These tests pin the helpers at the wasm seam: a device with no key
 * is never sent an unsealed copy, and an envelope that does not open is `null`.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest';

const mocks = vi.hoisted(() => ({
    seal_for_identity: vi.fn(),
    open_sealed_for_identity: vi.fn(),
}));

vi.mock('../../../core/bindings/wasm/pkg/index.js', () => ({
    seal_for_identity: mocks.seal_for_identity,
    open_sealed_for_identity: mocks.open_sealed_for_identity,
    IdentityHandle: class {},
}));

import {
    openSealedGroupEnvelope,
    sealGroupCiphertext,
    sealingKeysByAddress,
} from './group_sealing';
import type { GroupDeviceRecipient } from './group_recipients';

/** A deterministic 33-byte identity key with the Curve25519 type tag. */
function key(seed: number): Uint8Array {
    const bytes = new Uint8Array(33).fill(seed);
    bytes[0] = 0x05;
    return bytes;
}

function recipient(address: string, identityKey: Uint8Array): GroupDeviceRecipient {
    return { accountHandle: address.split(':')[0], deviceId: 0, identityKey, address };
}

const CIPHERTEXT = new Uint8Array([0xaa, 0xbb, 0xcc]);
const INNER = new Uint8Array([0x01, 0x02]);
const SEALED = new Uint8Array([0x90, 0x91]);

describe('sealingKeysByAddress', () => {
    it('maps each address to its identity key', () => {
        const keys = sealingKeysByAddress([
            recipient('alice', key(0xa1)),
            recipient('alice:2', key(0xa2)),
        ]);

        expect(keys.get('alice')).toEqual(key(0xa1));
        expect(keys.get('alice:2')).toEqual(key(0xa2));
    });

    it('keeps the first key when an address appears twice', () => {
        const keys = sealingKeysByAddress([
            recipient('alice', key(0xa1)),
            recipient('alice', key(0xb1)),
        ]);

        expect(keys.get('alice')).toEqual(key(0xa1));
    });

    it('returns an empty map when there are no recipients', () => {
        expect(sealingKeysByAddress([]).size).toBe(0);
    });
});

describe('sealGroupCiphertext', () => {
    beforeEach(() => {
        for (const mock of Object.values(mocks)) mock.mockReset();
        mocks.seal_for_identity.mockReturnValue(SEALED);
    });

    it('seals the ciphertext to the key registered for the address', () => {
        const keys = new Map([['alice', key(0xa1)]]);

        const sealed = sealGroupCiphertext(keys, 'alice', CIPHERTEXT);

        expect(mocks.seal_for_identity).toHaveBeenCalledWith(key(0xa1), CIPHERTEXT);
        expect(sealed).toBe(SEALED);
    });

    it('throws when no sealing key is known for the address', () => {
        const keys = new Map([['alice', key(0xa1)]]);

        expect(() => sealGroupCiphertext(keys, 'bob', CIPHERTEXT)).toThrow(
            'no sealing key for group recipient device',
        );
    });

    it('does not seal anything for an address with no key', () => {
        const keys = new Map([['alice', key(0xa1)]]);

        expect(() => sealGroupCiphertext(keys, 'bob', CIPHERTEXT)).toThrow();
        expect(mocks.seal_for_identity).not.toHaveBeenCalled();
    });

    it('rethrows when seal_for_identity throws', () => {
        mocks.seal_for_identity.mockImplementation(() => {
            throw new Error('malformed identity key');
        });
        const keys = new Map([['alice', key(0xa1)]]);

        expect(() => sealGroupCiphertext(keys, 'alice', CIPHERTEXT)).toThrow(
            'malformed identity key',
        );
    });
});

describe('openSealedGroupEnvelope', () => {
    beforeEach(() => {
        for (const mock of Object.values(mocks)) mock.mockReset();
    });

    it('returns the inner bytes that open_sealed_for_identity returns', () => {
        mocks.open_sealed_for_identity.mockReturnValue(INNER);
        const identity = {} as never;

        const inner = openSealedGroupEnvelope(identity, SEALED);

        expect(mocks.open_sealed_for_identity).toHaveBeenCalledWith(identity, SEALED);
        expect(inner).toBe(INNER);
    });

    it('returns null when open_sealed_for_identity throws', () => {
        mocks.open_sealed_for_identity.mockImplementation(() => {
            throw new Error('open failed');
        });

        expect(openSealedGroupEnvelope({} as never, SEALED)).toBeNull();
    });
});
