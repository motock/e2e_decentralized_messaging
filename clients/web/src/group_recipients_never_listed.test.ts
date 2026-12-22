/** @vitest-environment jsdom */
/**
 * WB-13: tell "this member has never published a device list" apart from
 * "this member's device list could not be used".
 *
 * An account with a single device never publishes a device list, so the relay
 * holding none is the normal case, not a fault. The resolver still falls back
 * to the bare primary address and still reports the member in
 * `unresolvedMembers`; it now ALSO reports the member in `neverListedMembers`,
 * so a caller can stay quiet about it.
 *
 * A member is never-listed only when the relay returned no list AND no version
 * of that member's list has ever been applied. A list that fails verification,
 * names no devices, or has gone missing after an earlier version was applied is
 * NOT never-listed: those stay loud.
 *
 * `verify_device_list` is mocked at the WASM boundary, as in
 * `group_recipients_floor.test.ts`, so the real `lookupDeviceList` runs.
 */

import { beforeEach, describe, expect, it, vi } from 'vitest';

const mocks = vi.hoisted(() => ({
    verify_device_list: vi.fn(),
}));

vi.mock('../../../core/bindings/wasm/pkg/index.js', () => ({
    verify_device_list: mocks.verify_device_list,
    group_create: vi.fn(),
    group_add_member: vi.fn(),
    group_remove_member: vi.fn(),
    group_encrypt: vi.fn(),
    group_decrypt: vi.fn(),
    group_to_bytes: vi.fn(),
    group_from_bytes: vi.fn(),
    bundle_identity_key_bytes: vi.fn(),
    seal_for_identity: vi.fn(),
    IdentityHandle: class {
        constructor(public bytes: Uint8Array) {}
        public_bytes() {
            return this.bytes;
        }
    },
    GroupHandle: class {
        constructor(public members: Uint8Array[]) {}
    },
}));

vi.mock('./wasm_init', () => ({ ensureWasmInit: async () => {} }));

import { packEntries, type DiscoveryTransport } from './discovery';
import { resolveGroupRecipients } from './group_recipients';

/** A deterministic 33-byte identity key with the Curve25519 type tag. */
function key(seed: number): Uint8Array {
    const bytes = new Uint8Array(33).fill(seed);
    bytes[0] = 0x05;
    return bytes;
}

/** A transport that serves `blobs`; a handle with no blob has no list. */
function transportWith(blobs: Record<string, Uint8Array>): DiscoveryTransport {
    return {
        publishDiscovery: async () => {},
        lookupDiscovery: async (handle: string) => blobs[handle] ?? null,
    };
}

/** The signed blob the relay would hold; its contents are opaque here. */
const SIGNED_BLOB = new Uint8Array([0xde, 0xad, 0xbe, 0xef]);

/** A packed `u64_le(version) || entries` buffer, as `verify_device_list` returns. */
function verifiedList(
    version: number,
    entries: Array<{ deviceId: number; identityKey: Uint8Array }>,
): Uint8Array {
    return packEntries(
        version,
        entries.map((entry) => ({ ...entry, bundleBytes: new Uint8Array([0x01, 0x02]) })),
    );
}

function resolveAlice(options: {
    blobs?: Record<string, Uint8Array>;
    heldVersions?: Map<string, number>;
}) {
    return resolveGroupRecipients({
        members: [{ accountHandle: 'alice', identityKey: key(0xa1) }],
        ownDevices: [],
        ownAccountHandle: 'me',
        currentDeviceId: 0,
        ownIdentityKey: key(0x11),
        discovery: transportWith(options.blobs ?? {}),
        heldVersions: options.heldVersions,
    });
}

describe('WB-13: never-listed members', () => {
    beforeEach(() => {
        mocks.verify_device_list.mockReset();
        vi.spyOn(console, 'warn').mockImplementation(() => {});
    });

    it('should_report_a_member_with_no_list_and_no_applied_version_as_never_listed', async () => {
        const resolved = await resolveAlice({});

        expect(resolved.neverListedMembers).toEqual(['alice']);
    });

    it('should_still_report_a_never_listed_member_as_unresolved', async () => {
        const resolved = await resolveAlice({});

        expect(resolved.unresolvedMembers).toEqual(['alice']);
    });

    it('should_still_address_a_never_listed_member_at_its_bare_handle', async () => {
        const resolved = await resolveAlice({});

        expect(resolved.recipients.map((r) => r.address)).toEqual(['alice']);
    });

    it('should_not_report_a_member_whose_list_fails_verification_as_never_listed', async () => {
        mocks.verify_device_list.mockImplementation(() => {
            throw new Error('bad signature');
        });

        const resolved = await resolveAlice({ blobs: { alice: SIGNED_BLOB } });

        expect(resolved.neverListedMembers).toEqual([]);
        expect(resolved.unresolvedMembers).toEqual(['alice']);
    });

    it('should_not_report_a_member_whose_verified_list_is_empty_as_never_listed', async () => {
        mocks.verify_device_list.mockReturnValue(verifiedList(1, []));

        const resolved = await resolveAlice({ blobs: { alice: SIGNED_BLOB } });

        expect(resolved.neverListedMembers).toEqual([]);
        expect(resolved.unresolvedMembers).toEqual(['alice']);
    });

    it('should_not_report_a_member_whose_list_vanished_after_a_version_was_applied', async () => {
        const resolved = await resolveAlice({ heldVersions: new Map([['alice', 3]]) });

        expect(resolved.neverListedMembers).toEqual([]);
        expect(resolved.unresolvedMembers).toEqual(['alice']);
    });

    it('should_not_report_a_member_with_a_usable_list_at_all', async () => {
        mocks.verify_device_list.mockReturnValue(
            verifiedList(1, [
                { deviceId: 0, identityKey: key(0xa1) },
                { deviceId: 2, identityKey: key(0xa2) },
            ]),
        );

        const resolved = await resolveAlice({ blobs: { alice: SIGNED_BLOB } });

        expect(resolved.neverListedMembers).toEqual([]);
        expect(resolved.unresolvedMembers).toEqual([]);
    });
});
