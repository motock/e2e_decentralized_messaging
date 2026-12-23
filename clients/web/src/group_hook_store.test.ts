/** @vitest-environment jsdom */
/**
 * The group hook keeps each group under its own ID.
 *
 * A group's state and history are stored in records named after the group's
 * ID, and the group is listed in the index (see group_store.ts). The single
 * group an older build stored under fixed record names is moved over on the
 * first load.
 *
 * These tests drive the real hook and the real group_store over an in-memory
 * stand-in for StorageGate; the WASM bindings and the relay are mocked.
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

import { useGroupConversation } from './useGroupConversation';
import type { GroupTransport } from './GroupConversation';

/** A deterministic 33-byte identity key with the Curve25519 type tag. */
function key(seed: number): Uint8Array {
    const bytes = new Uint8Array(33).fill(seed);
    bytes[0] = 0x05;
    return bytes;
}

const GROUP_ID = 'c'.repeat(32);
const STATE_ID = /^group-state:[0-9a-f]{32}$/;
const MESSAGES_ID = /^group-messages:[0-9a-f]{32}$/;
const ALICE = { recipientId: btoa(String.fromCharCode(...key(0xa1))), publicBytes: Array.from(key(0xa1)) };

interface Write {
    store: string;
    id: string;
    value: unknown;
}

/** An in-memory StorageGate stand-in that keeps what is put and records every write. */
function makeGate(options: { failIndexRead?: boolean } = {}) {
    const records = new Map<string, unknown>();
    const writes: Write[] = [];
    return {
        records,
        writes,
        open: async () => {},
        get: async (store: string, id: string) => {
            if (options.failIndexRead && id === 'group-index') throw new Error('decryption failed');
            return records.get(`${store}/${id}`) ?? null;
        },
        put: async (store: string, id: string, value: unknown) => {
            records.set(`${store}/${id}`, value);
            writes.push({ store, id, value });
        },
    };
}

type Gate = ReturnType<typeof makeGate>;

const transport: GroupTransport = {
    lookupPrekey: async () => key(0xa1),
    sendEnvelope: async () => {},
    pickupEnvelope: async () => {
        throw new Error('NotFound');
    },
};

/** Render the hook over `gate` and wait until it has finished loading. */
async function renderReady(gate: Gate) {
    const identity = { public_bytes: () => key(0x11) } as never;
    const view = renderHook(() =>
        useGroupConversation({
            transport,
            storageGate: gate as never,
            identity,
            selfRecipientId: 'me',
            ownAccountHandle: 'me',
            currentDeviceId: 0,
        }),
    );
    await waitFor(() => expect(view.result.current.ready).toBe(true));
    return view;
}

/** Create a group through the hook and wait for its state to be stored. */
async function createGroup(view: Awaited<ReturnType<typeof renderReady>>, gate: Gate) {
    act(() => view.result.current.createGroup());
    await waitFor(() => expect(gate.writes.some((w) => STATE_ID.test(w.id))).toBe(true));
}

const storedIndex = (gate: Gate) =>
    gate.records.get('session/group-index') as
        | { groups: Array<{ id: string; name: string }>; activeId: string | null }
        | undefined;

beforeEach(() => {
    for (const mock of Object.values(mocks)) mock.mockReset();
    mocks.group_create.mockImplementation(() => ({ members: [] }));
    mocks.group_add_member.mockImplementation((group: unknown) => group);
    mocks.group_remove_member.mockImplementation((group: unknown) => group);
    mocks.group_to_bytes.mockReturnValue(new Uint8Array([0x01]));
    mocks.group_from_bytes.mockImplementation(() => ({ members: [] }));
    mocks.bundle_identity_key_bytes.mockReturnValue(key(0xa1));
});

describe('creating a group', () => {
    it('writes nothing when the hook loads over an empty store', async () => {
        const gate = makeGate();

        await renderReady(gate);

        expect(gate.writes).toEqual([]);
    });

    it('lists the new group in the index as the open group', async () => {
        const gate = makeGate();
        const view = await renderReady(gate);

        await createGroup(view, gate);

        const index = storedIndex(gate)!;
        expect(index.groups).toHaveLength(1);
        expect(index.groups[0].name).toBe('Group');
        expect(index.activeId).toBe(index.groups[0].id);
    });

    it('stores the group state under the ID the index lists', async () => {
        const gate = makeGate();
        const view = await renderReady(gate);

        await createGroup(view, gate);

        const groupId = storedIndex(gate)!.groups[0].id;
        expect(gate.records.has(`session/group-state:${groupId}`)).toBe(true);
    });

    it('lists the group in the index before storing any record of the group', async () => {
        const gate = makeGate();
        const view = await renderReady(gate);

        await createGroup(view, gate);

        expect(gate.writes[0].id).toBe('group-index');
    });

    it('stores the group history under the same group ID', async () => {
        const gate = makeGate();
        const view = await renderReady(gate);

        await createGroup(view, gate);

        const groupId = storedIndex(gate)!.groups[0].id;
        await waitFor(() => expect(gate.records.has(`messages/group-messages:${groupId}`)).toBe(true));
    });

    it('never writes the fixed record names older builds used', async () => {
        const gate = makeGate();
        const view = await renderReady(gate);

        await createGroup(view, gate);
        await waitFor(() => expect(gate.writes.some((w) => MESSAGES_ID.test(w.id))).toBe(true));

        expect(gate.writes.filter((w) => w.id === 'group-state' || w.id === 'group-messages')).toEqual([]);
    });
});

describe('loading a stored group', () => {
    it('restores the members of the open group from its own record', async () => {
        const gate = makeGate();
        gate.records.set('session/group-index', {
            version: 1,
            groups: [{ id: GROUP_ID, name: 'Book club', createdAt: 1 }],
            activeId: GROUP_ID,
        });
        gate.records.set(`session/group-state:${GROUP_ID}`, { members: [ALICE], blob: [1] });

        const view = await renderReady(gate);

        await waitFor(() => expect(view.result.current.realMembers.map((m) => m.recipientId)).toEqual([ALICE.recipientId]));
    });

    it('restores the history of the open group from its own record', async () => {
        const gate = makeGate();
        gate.records.set('session/group-index', {
            version: 1,
            groups: [{ id: GROUP_ID, name: 'Book club', createdAt: 1 }],
            activeId: GROUP_ID,
        });
        gate.records.set(`messages/group-messages:${GROUP_ID}`, [{ sender: 'alice', text: 'hello' }]);

        const view = await renderReady(gate);

        await waitFor(() => expect(view.result.current.messages).toHaveLength(1));
    });

    it('does not load the state of a group that is not the open one', async () => {
        const other = 'd'.repeat(32);
        const gate = makeGate();
        gate.records.set('session/group-index', {
            version: 1,
            groups: [
                { id: GROUP_ID, name: 'Book club', createdAt: 1 },
                { id: other, name: 'Family', createdAt: 2 },
            ],
            activeId: GROUP_ID,
        });
        gate.records.set(`session/group-state:${other}`, { members: [ALICE], blob: [1] });

        const view = await renderReady(gate);

        expect(view.result.current.realMembers).toEqual([]);
        expect(view.result.current.group).toBeNull();
    });

    it('keeps the group after a reload of the hook over the same store', async () => {
        const gate = makeGate();
        const first = await renderReady(gate);
        await createGroup(first, gate);
        act(() => first.result.current.setPeerIdInput(ALICE.recipientId));
        await act(async () => {
            await first.result.current.addPeer();
        });
        await waitFor(() => expect(first.result.current.realMembers).toHaveLength(1));
        first.unmount();

        const second = await renderReady(gate);

        await waitFor(() => expect(second.result.current.realMembers.map((m) => m.recipientId)).toEqual([ALICE.recipientId]));
        expect(storedIndex(gate)!.groups).toHaveLength(1);
    });

    it('reuses a listed group that never got a member instead of listing another', async () => {
        const gate = makeGate();
        const first = await renderReady(gate);
        await createGroup(first, gate);
        first.unmount();
        const second = await renderReady(gate);

        act(() => second.result.current.createGroup());
        await waitFor(() => expect(second.result.current.group).not.toBeNull());

        expect(storedIndex(gate)!.groups).toHaveLength(1);
    });
});

describe('the group an older build stored', () => {
    function gateWithOldGroup(): Gate {
        const gate = makeGate();
        gate.records.set('session/group-state', { members: [ALICE], blob: [1] });
        gate.records.set('messages/group-messages', [{ sender: 'alice', text: 'hello' }]);
        return gate;
    }

    it('is restored with its members', async () => {
        const view = await renderReady(gateWithOldGroup());

        await waitFor(() => expect(view.result.current.realMembers.map((m) => m.recipientId)).toEqual([ALICE.recipientId]));
    });

    it('is restored with its history', async () => {
        const view = await renderReady(gateWithOldGroup());

        await waitFor(() => expect(view.result.current.messages).toHaveLength(1));
    });

    it('is listed in the index under a new ID', async () => {
        const gate = gateWithOldGroup();

        await renderReady(gate);

        expect(storedIndex(gate)!.groups).toHaveLength(1);
        expect(storedIndex(gate)!.groups[0].id).toMatch(/^[0-9a-f]{32}$/);
    });

    it('no longer holds ratchet state under the old fixed name', async () => {
        const gate = gateWithOldGroup();

        await renderReady(gate);

        expect(gate.records.get('session/group-state')).toBeNull();
    });
});

describe('a group list that cannot be read', () => {
    it('leaves the hook ready with no group', async () => {
        const errorSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
        const gate = makeGate({ failIndexRead: true });
        gate.records.set(`session/group-state:${GROUP_ID}`, { members: [ALICE], blob: [1] });

        const view = await renderReady(gate);

        expect(view.result.current.group).toBeNull();
        expect(view.result.current.realMembers).toEqual([]);
        errorSpy.mockRestore();
    });

    it('stores no group record when a group is then created', async () => {
        const errorSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
        const gate = makeGate({ failIndexRead: true });
        const view = await renderReady(gate);

        act(() => view.result.current.createGroup());
        await waitFor(() => expect(view.result.current.group).not.toBeNull());
        await act(async () => {
            await new Promise((resolve) => setTimeout(resolve, 20));
        });

        expect(gate.writes).toEqual([]);
        errorSpy.mockRestore();
    });

    it('does not log the stored record when the list cannot be read', async () => {
        const errorSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
        const gate = makeGate({ failIndexRead: true });

        await renderReady(gate);

        expect(JSON.stringify(errorSpy.mock.calls.map((call) => call[0]))).not.toContain('blob');
        errorSpy.mockRestore();
    });
});

describe('telling the caller a group was listed', () => {
    /** Render the hook over `gate` with a listener and wait until it has loaded. */
    async function renderWithListener(gate: Gate, onGroupListed: () => void) {
        const identity = { public_bytes: () => key(0x11) } as never;
        const view = renderHook(() =>
            useGroupConversation({
                transport,
                storageGate: gate as never,
                identity,
                selfRecipientId: 'me',
                ownAccountHandle: 'me',
                currentDeviceId: 0,
                onGroupListed,
            }),
        );
        await waitFor(() => expect(view.result.current.ready).toBe(true));
        return view;
    }

    it('calls the listener once the index holds a group the hook listed', async () => {
        const gate = makeGate();
        const indexWhenCalled: unknown[] = [];
        const onGroupListed = vi.fn(() => indexWhenCalled.push(storedIndex(gate)));
        const view = await renderWithListener(gate, onGroupListed);

        await createGroup(view, gate);

        expect(onGroupListed).toHaveBeenCalledTimes(1);
        expect(indexWhenCalled[0]).toMatchObject({ groups: [{ name: 'Group' }] });
    });

    it('does not call the listener while only loading', async () => {
        const gate = makeGate();
        const onGroupListed = vi.fn();

        await renderWithListener(gate, onGroupListed);

        expect(onGroupListed).not.toHaveBeenCalled();
    });

    it('does not call the listener when it reuses a group already listed', async () => {
        const gate = makeGate();
        gate.records.set('session/group-index', {
            version: 1,
            groups: [{ id: GROUP_ID, name: 'Book club', createdAt: 1 }],
            activeId: GROUP_ID,
        });
        const onGroupListed = vi.fn();
        const view = await renderWithListener(gate, onGroupListed);

        await createGroup(view, gate);

        expect(onGroupListed).not.toHaveBeenCalled();
        expect(storedIndex(gate)!.groups.map((group) => group.id)).toEqual([GROUP_ID]);
    });
});
