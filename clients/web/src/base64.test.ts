import { afterEach, describe, expect, test, vi } from 'vitest';
import { bytesToBase64 } from './base64';

describe('bytesToBase64', () => {
    afterEach(() => {
        vi.unstubAllGlobals();
    });

    test('encodes bytes as standard base64', () => {
        expect(bytesToBase64(new Uint8Array([104, 105, 33]))).toBe('aGkh');
    });

    test('encodes an empty input as an empty string', () => {
        expect(bytesToBase64(new Uint8Array())).toBe('');
    });

    test('pads the output when the input is not a multiple of three bytes', () => {
        expect(bytesToBase64(new Uint8Array([255]))).toBe('/w==');
    });

    test('uses the standard alphabet, not the URL-safe one', () => {
        expect(bytesToBase64(new Uint8Array([251, 255, 190]))).toBe('+/++');
    });

    test('works where Buffer does not exist, as in a browser', () => {
        vi.stubGlobal('Buffer', undefined);

        expect(bytesToBase64(new Uint8Array([1, 2, 3]))).toBe('AQID');
    });

    test('encodes a large input without overflowing the call stack', () => {
        const large = new Uint8Array(300_000).fill(65);

        expect(bytesToBase64(large)).toHaveLength(400_000);
    });
});
