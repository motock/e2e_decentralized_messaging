import { readFileSync } from 'fs';
import path from 'node:path';
import { describe, expect, test } from 'vitest';

// The WASM `sign_device_list` takes its version as a 64-bit integer, which JavaScript must pass
// as a BigInt. Passing a plain number throws "Cannot convert 1 to a BigInt" in the real module,
// but the tests that cover these callers replace the module with fakes that accept a number, so
// that mistake passed every test and broke device linking in the browser. Pin the source instead.
const PASSES_A_BIGINT_VERSION = /sign_device_list\(\s*[^,()]+\(\),\s*BigInt\(/;

function source(file: string): string {
    return readFileSync(path.resolve(__dirname, '..', 'src', file), 'utf8');
}

describe('callers of sign_device_list pass the version as a BigInt', () => {
    test('linking a new device signs with a BigInt version', () => {
        expect(source('link_primary.ts')).toMatch(PASSES_A_BIGINT_VERSION);
    });

    test('revoking a device signs with a BigInt version', () => {
        expect(source('revocation.ts')).toMatch(PASSES_A_BIGINT_VERSION);
    });

    test('publishing the first own device list signs with a BigInt version', () => {
        expect(source('App.tsx')).toMatch(PASSES_A_BIGINT_VERSION);
    });

    test('the pattern rejects a call that passes a plain number', () => {
        expect('sign_device_list(\n  handle.private_bytes(),\n  version,\n  packed)').not.toMatch(
            PASSES_A_BIGINT_VERSION,
        );
    });
});
