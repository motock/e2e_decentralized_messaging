/**
 * `recipientIdToPublicBytes`: a recipient id is the base64 of the account's 33-byte identity
 * key, so a complete id can be turned back into the key it names. Anything that is not exactly
 * such an id (a partly typed id, a linked-device address, free text) names no key.
 */
import { describe, it, expect, vi } from 'vitest';

vi.mock('../../../core/bindings/wasm/pkg/index.js', () => ({}));

import { recipientIdFromPublicBytes, recipientIdToPublicBytes } from '../src/identity';

const KEY = Uint8Array.from({ length: 33 }, (_, i) => (i === 0 ? 5 : i * 7));
const RECIPIENT_ID = recipientIdFromPublicBytes(KEY);

describe('recipientIdToPublicBytes', () => {
    it('returns the 33-byte key a recipient id names', () => {
        expect(recipientIdToPublicBytes(RECIPIENT_ID)).toEqual(KEY);
    });

    it('returns null for an empty id', () => {
        expect(recipientIdToPublicBytes('')).toBeNull();
    });

    it('returns null for text that is not base64', () => {
        expect(recipientIdToPublicBytes('not a recipient id!')).toBeNull();
    });

    it('returns null for base64 of 32 bytes', () => {
        expect(recipientIdToPublicBytes(recipientIdFromPublicBytes(KEY.slice(0, 32)))).toBeNull();
    });

    it('returns null for base64 of 34 bytes', () => {
        const tooLong = new Uint8Array(34).fill(5);

        expect(recipientIdToPublicBytes(recipientIdFromPublicBytes(tooLong))).toBeNull();
    });

    it('returns null for a partly typed id', () => {
        expect(recipientIdToPublicBytes(RECIPIENT_ID.slice(0, 20))).toBeNull();
    });

    it('returns null for an id with surrounding whitespace', () => {
        expect(recipientIdToPublicBytes(` ${RECIPIENT_ID}`)).toBeNull();
    });

    it('returns null for a linked-device address', () => {
        expect(recipientIdToPublicBytes(`${RECIPIENT_ID}:2`)).toBeNull();
    });
});
