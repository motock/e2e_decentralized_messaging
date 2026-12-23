/** @vitest-environment jsdom */
/**
 * GF-3: fan the group ciphertext out to every recipient DEVICE address.
 *
 * A group envelope carries one ciphertext whose per-message key is wrapped
 * separately for each roster identity key. That one ciphertext is sealed
 * separately to each device's identity key before delivery (HARD-5), so every
 * device mailbox — the bare handle for device 0 and `${handle}:${deviceId}` for
 * each linked device — receives different bytes, and the relay cannot read the
 * roster from them.
 *
 * These tests drive the real hook (`useGroupConversation`) with the WASM
 * bindings, the storage gate and the relay transport mocked at their seams, and
 * pin:
 *
 *  - a two-device member receives two sends (bare + `:2`), each sealed to that
 *    device's own identity key;
 *  - the sender's own second device receives exactly one send;
 *  - exactly one `group_encrypt` and one persist per send (no per-device
 *    re-encryption or re-persistence), and one `seal_for_identity` per device;
 *  - a device whose seal fails is sent nothing while the others still receive;
 *  - one device failing reports `partial` while the other still receives;
 *  - every device failing reports `failed`;
 *  - no duplicate addresses are ever delivered to;
 *  - no key or device-list bytes are logged.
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
    sign_group_frame: vi.fn(),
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
    sign_group_frame: mocks.sign_group_frame,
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
import { decodeGroupFrame } from './group_wire';
import type { GroupTransport } from './GroupConversation';
import type { DeviceListEntry } from './Conversation';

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

/**
 * The fake sealed form is the recipient key followed by the inner bytes. This is
 * what the mocked seal produced for one device, taken apart again: the key it
 * was sealed to, and the group ciphertext inside the signed group frame.
 */
const unsealed = (sealed: ArrayLike<number> | undefined) => {
    const bytes = Uint8Array.from(sealed ?? []);
    return { sealedTo: bytes.slice(0, 33), ciphertext: decodeGroupFrame(bytes.slice(33))?.ciphertext };
};

interface Harness {
    sent: Array<{ address: string; ciphertext: Uint8Array }>;
    gate: { open: () => Promise<void>; get: () => Promise<null>; put: ReturnType<typeof vi.fn> };
}

/**
 * Render the hook with one real member (`alice`) and, optionally, the sender's
 * own linked device, then run a single send.
 */
async function runSend(options: {
    aliceDevices?: Array<{ deviceId: number; identityKey: Uint8Array }>;
    aliceListAvailable?: boolean;
    ownDevices?: DeviceListEntry[];
    sendEnvelope?: (address: string, ciphertext: Uint8Array) => Promise<void>;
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
            if (options.sendEnvelope) await options.sendEnvelope(address, ciphertext);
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
            ownDevices: options.ownDevices,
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

describe('GF-3 group device fan-out', () => {
    beforeEach(() => {
        for (const mock of Object.values(mocks)) mock.mockReset();
        mocks.group_create.mockImplementation(() => ({ members: [] }));
        mocks.group_add_member.mockImplementation((group: unknown) => group);
        mocks.group_remove_member.mockImplementation((group: unknown) => group);
        mocks.group_encrypt.mockReturnValue(CIPHERTEXT);
        mocks.sign_group_frame.mockReturnValue(new Uint8Array(64).fill(0x5c));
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
    });

    it('seals the one ciphertext separately to each device of a two-device member', async () => {
        const { sent } = await runSend({});

        expect(sent.map((s) => s.address).sort()).toEqual([ALICE, `${ALICE}:2`]);
        const byAddress = new Map(sent.map((s) => [s.address, Array.from(s.ciphertext)]));
        expect(unsealed(byAddress.get(ALICE))).toEqual({ sealedTo: key(0xa1), ciphertext: CIPHERTEXT });
        expect(unsealed(byAddress.get(`${ALICE}:2`))).toEqual({ sealedTo: key(0xa2), ciphertext: CIPHERTEXT });
    });

    it('calls group_encrypt once and seal_for_identity once per device', async () => {
        await runSend({});

        expect(mocks.group_encrypt).toHaveBeenCalledTimes(1);
        expect(mocks.seal_for_identity).toHaveBeenCalledTimes(2);
    });

    it('seals the unchanged group ciphertext for every device', async () => {
        await runSend({});

        for (const call of mocks.seal_for_identity.mock.calls) {
            expect(decodeGroupFrame(call[1])?.ciphertext).toEqual(CIPHERTEXT);
        }
    });

    it('seals the same signed frame for every device', async () => {
        await runSend({});

        const frames = mocks.seal_for_identity.mock.calls.map((call) => Array.from(call[1] as Uint8Array).join(','));
        expect(new Set(frames).size).toBe(1);
    });

    it('signs the group ciphertext once per send', async () => {
        await runSend({});

        expect(mocks.sign_group_frame).toHaveBeenCalledTimes(1);
        expect(Array.from(mocks.sign_group_frame.mock.calls[0][2])).toEqual(Array.from(CIPHERTEXT));
    });

    it('sends nothing to a device whose seal fails, and still sends to the others', async () => {
        mocks.seal_for_identity.mockImplementation((recipientKey: Uint8Array, inner: Uint8Array) => {
            if (recipientKey[1] === 0xa2) throw new Error('seal failed');
            return Uint8Array.from([...recipientKey, ...inner]);
        });

        const { sent } = await runSend({});

        expect(sent.map((s) => s.address)).toEqual([ALICE]);
    });

    it("sends once to the sender's own second device", async () => {
        const { sent } = await runSend({
            ownDevices: [
                { deviceId: 0, identityKey: key(0x11), bundleBytes: new Uint8Array([0x01]) },
                { deviceId: 3, identityKey: key(0x13), bundleBytes: new Uint8Array([0x01]) },
            ],
        });

        const ownDeliveries = sent.filter((s) => s.address.startsWith('me'));
        expect(ownDeliveries.map((s) => s.address)).toEqual(['me:3']);
        expect(unsealed(ownDeliveries[0].ciphertext)).toEqual({ sealedTo: key(0x13), ciphertext: CIPHERTEXT });
    });

    it("does not count the sender's own devices as a member in the outcome", async () => {
        const { result } = await runSend({
            ownDevices: [
                { deviceId: 0, identityKey: key(0x11), bundleBytes: new Uint8Array([0x01]) },
                { deviceId: 3, identityKey: key(0x13), bundleBytes: new Uint8Array([0x01]) },
            ],
        });

        // One real member (`alice`), so the UI must say "sent to 1 of 1", not
        // "sent to 1 of 2": the sender's own linked device is a delivery
        // target, never a member of the group.
        const message = result.current.messages.at(-1);
        expect(message?.sendStatus).toBe('sent');
        expect(message?.sendTotal).toBe(1);
        expect(message?.sendFailures).toBe(0);
        expect(result.current.sendError).toBeNull();
    });

    it("reports sent when only the sender's own second device fails", async () => {
        const { sent, result } = await runSend({
            ownDevices: [
                { deviceId: 0, identityKey: key(0x11), bundleBytes: new Uint8Array([0x01]) },
                { deviceId: 3, identityKey: key(0x13), bundleBytes: new Uint8Array([0x01]) },
            ],
            sendEnvelope: async (address) => {
                if (address === 'me:3') throw new Error('relay unavailable');
            },
        });

        // The own device was still attempted...
        expect(sent.map((s) => s.address).sort()).toEqual([ALICE, `${ALICE}:2`, 'me:3']);
        // ...but its failure is not a member failure: every real member got it.
        const message = result.current.messages.at(-1);
        expect(message?.sendStatus).toBe('sent');
        expect(message?.sendTotal).toBe(1);
        expect(message?.sendFailures).toBe(0);
        expect(result.current.sendError).toBeNull();
    });

    it("counts a real member's device failure but not the sender's own", async () => {
        const { result } = await runSend({
            ownDevices: [
                { deviceId: 0, identityKey: key(0x11), bundleBytes: new Uint8Array([0x01]) },
                { deviceId: 3, identityKey: key(0x13), bundleBytes: new Uint8Array([0x01]) },
            ],
            sendEnvelope: async (address) => {
                if (address === 'me:3' || address === `${ALICE}:2`) {
                    throw new Error('relay unavailable');
                }
            },
        });

        const message = result.current.messages.at(-1);
        expect(message?.sendStatus).toBe('partial');
        expect(message?.sendTotal).toBe(1);
        expect(message?.sendFailures).toBe(1);
        expect(result.current.sendError).toBe('Sent to 0 of 1 members.');
    });

    it('encrypts once and persists the session once per send, not once per device', async () => {
        const { gate } = await runSend({
            ownDevices: [
                { deviceId: 0, identityKey: key(0x11), bundleBytes: new Uint8Array([0x01]) },
                { deviceId: 3, identityKey: key(0x13), bundleBytes: new Uint8Array([0x01]) },
            ],
        });

        expect(mocks.group_encrypt).toHaveBeenCalledTimes(1);
        // Two session writes per send: the pre-encrypt roster/floor save and the
        // post-encrypt ratchet-position save. Neither is per device.
        const sessionWrites = gate.put.mock.calls.filter((call) => String(call[1]).startsWith('group-state:'));
        expect(sessionWrites).toHaveLength(2);
    });

    it('reports partial when one device fails while the other still receives', async () => {
        const { sent, result } = await runSend({
            sendEnvelope: async (address) => {
                if (address === `${ALICE}:2`) throw new Error('relay unavailable');
            },
        });

        expect(sent.map((s) => s.address).sort()).toEqual([ALICE, `${ALICE}:2`]);
        const message = result.current.messages.at(-1);
        expect(message?.sendStatus).toBe('partial');
        expect(message?.sendFailures).toBe(1);
        expect(message?.sendTotal).toBe(1);
        expect(result.current.sendError).toBe('Sent to 0 of 1 members.');
    });

    it('reports failed when every device of every member fails', async () => {
        const { result } = await runSend({
            sendEnvelope: async () => {
                throw new Error('relay unavailable');
            },
        });

        const message = result.current.messages.at(-1);
        expect(message?.sendStatus).toBe('failed');
        expect(message?.sendFailures).toBe(1);
        expect(result.current.sendError).toBe('Failed to send: relay unavailable');
    });

    it('never delivers to a duplicate address', async () => {
        const { sent } = await runSend({
            ownDevices: [
                { deviceId: 0, identityKey: key(0x11), bundleBytes: new Uint8Array([0x01]) },
                { deviceId: 3, identityKey: key(0x13), bundleBytes: new Uint8Array([0x01]) },
            ],
        });

        const addresses = sent.map((s) => s.address);
        expect(new Set(addresses).size).toBe(addresses.length);
    });

    it('still delivers to a member that never published a device list, with no warning', async () => {
        const { sent, result } = await runSend({ aliceListAvailable: false });

        // The bare fallback address is the only one, and it is delivered to.
        expect(sent.map((s) => s.address)).toEqual([ALICE]);
        const message = result.current.messages.at(-1);
        expect(message?.sendStatus).toBe('sent');
        // A single-device account publishes no list, so this is not a gap
        // (WB-13). The warning for an unusable list is pinned in
        // `group_no_list_silent.test.ts`.
        expect(result.current.sendError).toBeNull();
    });

    it('does not log key or device-list bytes', async () => {
        const warn = vi.spyOn(console, 'warn').mockImplementation(() => {});
        const error = vi.spyOn(console, 'error').mockImplementation(() => {});
        const log = vi.spyOn(console, 'log').mockImplementation(() => {});

        try {
            await runSend({
                sendEnvelope: async (address) => {
                    if (address === `${ALICE}:2`) throw new Error('relay unavailable');
                },
            });

            const logged = [...warn.mock.calls, ...error.mock.calls, ...log.mock.calls]
                .flat()
                .map((entry) => (typeof entry === 'string' ? entry : JSON.stringify(entry)))
                .join(' ');

            // The identity keys and the signed list blob must never appear.
            expect(logged).not.toContain(Array.from(key(0xa1)).join(','));
            expect(logged).not.toContain(Array.from(key(0xa2)).join(','));
            // The signed device-list blob is `[0xde, 0xad]`; it must not leak as
            // a comma-joined array, as JSON (`{"0":222,"1":173}`) or as hex.
            expect(logged).not.toContain('222,173');
            expect(logged).not.toContain('"0":222');
            expect(logged).not.toContain('dead');
        } finally {
            warn.mockRestore();
            error.mockRestore();
            log.mockRestore();
        }
    });
});
