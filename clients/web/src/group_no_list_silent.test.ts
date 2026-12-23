/** @vitest-environment jsdom */
/**
 * WB-13: a group send stays quiet about a member who has never published a
 * device list, and stays loud about a member whose list could not be used.
 *
 * An account with one device publishes no device list, so "the relay has no
 * list" is the normal case. Warning "Only the primary device of N member(s)
 * could be reached." for it fired on every send to every single-device member
 * and so told the user nothing. The warning is kept for the cases that are a
 * real gap: a list that fails verification, or a verified list naming no
 * devices.
 *
 * The harness is the one `group_device_fanout.test.ts` uses: the real hook with
 * the WASM bindings, storage gate and relay transport mocked at their seams.
 */

import { beforeEach, describe, expect, it, vi } from 'vitest';
import { act, renderHook, waitFor } from '@testing-library/react';

const mocks = vi.hoisted(() => ({
    verify_device_list: vi.fn(),
    group_create: vi.fn(),
    group_add_member: vi.fn(),
    group_remove_member: vi.fn(),
    group_encrypt: vi.fn(),
    group_decrypt: vi.fn(),
    group_to_bytes: vi.fn(),
    group_from_bytes: vi.fn(),
    bundle_identity_key_bytes: vi.fn(),
    seal_for_identity: vi.fn(),
}));

vi.mock('../../../core/bindings/wasm/pkg/index.js', () => ({
    verify_device_list: mocks.verify_device_list,
    group_create: mocks.group_create,
    group_add_member: mocks.group_add_member,
    group_remove_member: mocks.group_remove_member,
    group_encrypt: mocks.group_encrypt,
    group_decrypt: mocks.group_decrypt,
    group_to_bytes: mocks.group_to_bytes,
    group_from_bytes: mocks.group_from_bytes,
    bundle_identity_key_bytes: mocks.bundle_identity_key_bytes,
    seal_for_identity: mocks.seal_for_identity,
    sign_group_frame: () => new Uint8Array(64),
    IdentityHandle: class {
        constructor(public bytes: Uint8Array) {}
        public_bytes() {
            return this.bytes;
        }
    },
    GroupHandle: class {
        constructor(public members: Uint8Array[] = []) {}
    },
}));

vi.mock('./wasm_init', () => ({ ensureWasmInit: async () => {} }));
vi.mock('./storage_key', () => ({ getStorageKey: () => new Uint8Array(32).fill(7) }));
vi.mock('./relay_transport', () => ({
    getRelayWsUrl: () => 'ws://relay.test',
    RelayTransport: class {
        sendEnvelope = async () => {};
        lookupPrekey = async () => new Uint8Array();
        pickupEnvelope = async () => {
            throw new Error('NotFound');
        };
    },
}));

import { packEntries, type DiscoveryTransport } from './discovery';
import { useGroupConversation } from './useGroupConversation';
import type { GroupTransport } from './GroupConversation';

/** A deterministic 33-byte identity key with the Curve25519 type tag. */
function key(seed: number): Uint8Array {
    const bytes = new Uint8Array(33).fill(seed);
    bytes[0] = 0x05;
    return bytes;
}

/** A member's recipient ID: the base64 of the identity key its bundle carries. */
const ALICE = btoa(String.fromCharCode(...key(0xa1)));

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

/** A discovery transport serving `blobs` per handle. */
function discoveryWith(blobs: Record<string, Uint8Array>): DiscoveryTransport {
    return {
        publishDiscovery: async () => {},
        lookupDiscovery: async (handle: string) => blobs[handle] ?? null,
    };
}

/** The ciphertext `group_encrypt` returns; each device receives it sealed to its own key. */
const CIPHERTEXT = new Uint8Array([0xaa, 0xbb, 0xcc, 0xdd]);

interface Harness {
    sent: Array<{ address: string; ciphertext: Uint8Array }>;
    gate: { open: () => Promise<void>; get: () => Promise<null>; put: ReturnType<typeof vi.fn> };
}

/**
 * Render the hook with one real member (`alice`), then run a single send.
 */
async function runSend(options: {
    aliceListAvailable?: boolean;
}): Promise<Harness & { result: ReturnType<typeof renderHook<ReturnType<typeof useGroupConversation>, unknown>>['result'] }> {
    const sent: Array<{ address: string; ciphertext: Uint8Array }> = [];
    const gate = {
        open: async () => {},
        get: async () => null,
        put: vi.fn(async () => {}),
    };
    const transport: GroupTransport = {
        lookupPrekey: async () => key(0xa1),
        sendEnvelope: async (address: string, ciphertext: Uint8Array) => {
            sent.push({ address, ciphertext: new Uint8Array(ciphertext) });
        },
        pickupEnvelope: async () => {
            throw new Error('NotFound');
        },
    };

    const blobs: Record<string, Uint8Array> = {};
    if (options.aliceListAvailable !== false) blobs[ALICE] = new Uint8Array([0xde, 0xad]);

    const identity = new (class {
        constructor(public bytes: Uint8Array) {}
        public_bytes() {
            return this.bytes;
        }
    })(key(0x11)) as never;

    const { result } = renderHook(() =>
        useGroupConversation({
            transport,
            storageGate: gate as never,
            identity,
            selfRecipientId: 'me',
            discovery: discoveryWith(blobs),
            ownAccountHandle: 'me',
            currentDeviceId: 0,
        }),
    );

    await waitFor(() => expect(result.current.ready).toBe(true));

    act(() => result.current.createGroup());
    await waitFor(() => expect(result.current.group).not.toBeNull());

    act(() => result.current.setPeerIdInput(ALICE));
    await act(async () => {
        await result.current.addPeer();
    });
    await waitFor(() => expect(result.current.realMembers).toHaveLength(1));

    act(() => result.current.setInput('hello group'));
    // Only the writes the send itself performs are of interest; createGroup and
    // addPeer persist too.
    gate.put.mockClear();
    await act(async () => {
        await result.current.send();
    });

    return { sent, gate, result };
}

const PRIMARY_ONLY_NOTE = 'Only the primary device of 1 member(s) could be reached.';

describe('WB-13 group send and members with no device list', () => {
    beforeEach(() => {
        for (const mock of Object.values(mocks)) mock.mockReset();
        mocks.group_create.mockImplementation(() => ({ members: [] }));
        mocks.group_add_member.mockImplementation((group: unknown) => group);
        mocks.group_remove_member.mockImplementation((group: unknown) => group);
        mocks.group_encrypt.mockReturnValue(CIPHERTEXT);
        mocks.group_to_bytes.mockReturnValue(new Uint8Array([0x01]));
        mocks.bundle_identity_key_bytes.mockReturnValue(key(0xa1));
        mocks.seal_for_identity.mockImplementation((recipientKey: Uint8Array, inner: Uint8Array) =>
            Uint8Array.from([...recipientKey, ...inner]),
        );
        mocks.verify_device_list.mockReturnValue(
            verifiedList(1, [
                { deviceId: 0, identityKey: key(0xa1) },
                { deviceId: 2, identityKey: key(0xa2) },
            ]),
        );
        vi.spyOn(console, 'warn').mockImplementation(() => {});
    });

    it('should_show_no_warning_when_a_member_has_never_published_a_list', async () => {
        const { result } = await runSend({ aliceListAvailable: false });

        expect(result.current.sendError).toBeNull();
    });

    it('should_still_deliver_to_the_bare_address_of_a_member_with_no_list', async () => {
        const { sent, result } = await runSend({ aliceListAvailable: false });

        expect(sent.map((s) => s.address)).toEqual([ALICE]);
        expect(result.current.messages.at(-1)?.sendStatus).toBe('sent');
    });

    it('should_warn_when_a_member_list_fails_verification', async () => {
        mocks.verify_device_list.mockImplementation(() => {
            throw new Error('bad signature');
        });

        const { sent, result } = await runSend({});

        expect(sent.map((s) => s.address)).toEqual([ALICE]);
        expect(result.current.sendError).toBe(PRIMARY_ONLY_NOTE);
    });

    it('should_warn_when_a_verified_member_list_names_no_devices', async () => {
        mocks.verify_device_list.mockReturnValue(verifiedList(1, []));

        const { sent, result } = await runSend({});

        expect(sent.map((s) => s.address)).toEqual([ALICE]);
        expect(result.current.sendError).toBe(PRIMARY_ONLY_NOTE);
    });

    it('should_show_no_warning_when_a_member_list_is_usable', async () => {
        const { sent, result } = await runSend({});

        expect(sent.map((s) => s.address).sort()).toEqual([ALICE, `${ALICE}:2`]);
        expect(result.current.sendError).toBeNull();
    });
});
