/** @vitest-environment jsdom */
/**
 * The group hook derives a new group's ID from its creator's key and invites
 * each person the creator adds.
 *
 * These tests drive the real hook, the real group store and the real
 * invitation code over an in-memory stand-in for StorageGate. The core is
 * replaced at its boundary: a bundle is its owner's identity key, "sealing"
 * keeps the plaintext readable so a test can decode what was sent, and the
 * group ID derivation mixes the creator's key with the salt.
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
    derive_group_id: vi.fn(),
    establish_session_from_bundle: vi.fn(),
    encrypt_message_sealed: vi.fn(),
}));

vi.mock('../../../core/bindings/wasm/pkg/index.js', () => ({
    ...mocks,
    IdentityHandle: class {},
    GroupHandle: class {},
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
import { decodeGroupControl, type GroupControl } from './group_control';
import { inviteFromControl } from './group_invites';
import { validatedGroupOrigin } from './group_origin';

/** A 33-byte identity key: the type byte, then `fill` 32 times. */
function key(fill: number): Uint8Array {
    const bytes = new Uint8Array(33).fill(fill);
    bytes[0] = 0x05;
    return bytes;
}

const idOf = (bytes: Uint8Array) => btoa(String.fromCharCode(...bytes));
const keyOf = (recipientId: string) => Uint8Array.from(atob(recipientId), (char) => char.charCodeAt(0));

const SELF_KEY = key(0x11);
const SELF = idOf(SELF_KEY);
const ALICE = idOf(key(0x41));
const BOB = idOf(key(0x52));
const LISTED_ID = 'c'.repeat(32);
const STATE_ID = /^group-state:[0-9a-f]{32}$/;

/** An in-memory StorageGate stand-in. */
function makeGate() {
    const records = new Map<string, unknown>();
    return {
        records,
        open: async () => {},
        get: async (store: string, id: string) => records.get(`${store}/${id}`) ?? null,
        put: async (store: string, id: string, value: unknown) => {
            records.set(`${store}/${id}`, value);
        },
    };
}

type Gate = ReturnType<typeof makeGate>;

/** A relay that holds a bundle for every key. */
const transport: GroupTransport = {
    lookupPrekey: async (recipientId: string) => keyOf(recipientId),
    sendEnvelope: async () => {},
    pickupEnvelope: async () => {
        throw new Error('NotFound');
    },
};

/** The connection invitations go out on; records what it is sent. */
function makeControlTransport() {
    const sent: { recipientId: string; control: GroupControl | null }[] = [];
    return {
        sent,
        lookupPrekey: vi.fn(async (recipientId: string) => keyOf(recipientId)),
        sendEnvelope: vi.fn(async (recipientId: string, envelope: Uint8Array) => {
            sent.push({ recipientId, control: decodeGroupControl(envelope) });
        }),
    };
}

type ControlTransport = ReturnType<typeof makeControlTransport>;

/** Render the hook over `gate` and wait until it has finished loading. */
async function renderReady(gate: Gate, controlTransport?: ControlTransport, selfRecipientId = SELF) {
    const identity = { public_bytes: () => SELF_KEY } as never;
    const view = renderHook(() =>
        useGroupConversation({
            transport,
            storageGate: gate as never,
            identity,
            selfRecipientId,
            ownAccountHandle: selfRecipientId,
            currentDeviceId: 0,
            controlTransport,
        }),
    );
    await waitFor(() => expect(view.result.current.ready).toBe(true));
    return view;
}

type View = Awaited<ReturnType<typeof renderReady>>;

const storedIndex = (gate: Gate) =>
    gate.records.get('session/group-index') as { groups: Array<{ id: string; name: string }>; activeId: string | null };

const stateIds = (gate: Gate) => [...gate.records.keys()].map((id) => id.replace('session/', '')).filter((id) => STATE_ID.test(id));

/** Create a group through the hook and wait until it is listed and stored. */
async function createGroup(view: View, gate: Gate) {
    act(() => view.result.current.createGroup());
    await waitFor(() => expect(stateIds(gate)).toHaveLength(1));
    await waitFor(() => expect(storedIndex(gate)?.groups).toHaveLength(1));
}

/** Add `recipientId` through the hook and wait until the add has finished. */
async function addPeer(view: View, recipientId: string) {
    act(() => view.result.current.setPeerIdInput(recipientId));
    await act(async () => {
        await view.result.current.addPeer();
    });
}

beforeEach(() => {
    for (const mock of Object.values(mocks)) mock.mockReset();
    mocks.group_create.mockImplementation(() => ({ members: [] }));
    mocks.group_add_member.mockImplementation((group: unknown) => group);
    mocks.group_remove_member.mockImplementation((group: unknown) => group);
    mocks.group_to_bytes.mockReturnValue(new Uint8Array([0x01]));
    mocks.group_from_bytes.mockImplementation(() => ({ members: [] }));
    mocks.bundle_identity_key_bytes.mockImplementation((bundle: Uint8Array) => bundle.slice());
    mocks.derive_group_id.mockImplementation((creatorKey: Uint8Array, salt: Uint8Array) =>
        Uint8Array.from(salt, (byte, i) => byte ^ creatorKey[i + 1]),
    );
    mocks.establish_session_from_bundle.mockImplementation(() => ({}));
    mocks.encrypt_message_sealed.mockImplementation((_session: unknown, plaintext: Uint8Array) => plaintext.slice());
});

describe('creating a group', () => {
    it('lists the group under an ID its creator and a stored salt derive', async () => {
        const gate = makeGate();
        const view = await renderReady(gate);

        await createGroup(view, gate);

        const groupId = storedIndex(gate).groups[0].id;
        expect(validatedGroupOrigin(gate.records.get(`session/group-origin:${groupId}`), groupId)).toMatchObject({
            creatorId: SELF,
            revision: 0,
        });
    });

    it('stores the group state under the derived ID', async () => {
        const gate = makeGate();
        const view = await renderReady(gate);

        await createGroup(view, gate);

        expect(stateIds(gate)).toEqual([`group-state:${storedIndex(gate).groups[0].id}`]);
    });

    it('gives a group that was only listed a derived ID and keeps its name', async () => {
        const gate = makeGate();
        gate.records.set('session/group-index', {
            version: 1,
            groups: [{ id: LISTED_ID, name: 'Book club', createdAt: 1 }],
            activeId: LISTED_ID,
        });
        const view = await renderReady(gate);

        act(() => view.result.current.createGroup());
        await waitFor(() => expect(storedIndex(gate).groups[0].id).not.toBe(LISTED_ID));

        const listed = storedIndex(gate).groups;
        expect(listed.map((group) => group.name)).toEqual(['Book club']);
        expect(validatedGroupOrigin(gate.records.get(`session/group-origin:${listed[0].id}`), listed[0].id)).not.toBeNull();
        expect(storedIndex(gate).activeId).toBe(listed[0].id);
    });

    it('still creates a group, with no origin, when no ID can be derived', async () => {
        const gate = makeGate();
        const warn = vi.spyOn(console, 'warn').mockImplementation(() => {});
        mocks.derive_group_id.mockImplementation(() => {
            throw new Error('BadInput');
        });
        const view = await renderReady(gate);

        await createGroup(view, gate);

        expect([...gate.records.keys()].filter((id) => id.includes('group-origin'))).toEqual([]);
        warn.mockRestore();
    });
});

describe('adding a person to a group this client created', () => {
    it('sends them an invitation they believe', async () => {
        const gate = makeGate();
        const control = makeControlTransport();
        const view = await renderReady(gate, control);
        await createGroup(view, gate);

        await addPeer(view, ALICE);

        expect(control.sent).toHaveLength(1);
        expect(control.sent[0].recipientId).toBe(ALICE);
        expect(inviteFromControl(control.sent[0].control!, SELF_KEY, ALICE, 5)).toMatchObject({
            groupId: storedIndex(gate).groups[0].id,
            name: 'Group',
            members: [SELF, ALICE],
            creatorId: SELF,
            revision: 1,
        });
    });

    it('names everyone already in the group in a later invitation', async () => {
        const gate = makeGate();
        const control = makeControlTransport();
        const view = await renderReady(gate, control);
        await createGroup(view, gate);
        await addPeer(view, ALICE);

        await addPeer(view, BOB);

        expect(control.sent[1].recipientId).toBe(BOB);
        expect(control.sent[1].control).toMatchObject({ revision: 2, members: [SELF, ALICE, BOB] });
    });

    it('adds the person and says so when the invitation cannot be sent', async () => {
        const gate = makeGate();
        const control = makeControlTransport();
        control.sendEnvelope.mockRejectedValueOnce(new Error('relay refused'));
        const view = await renderReady(gate, control);
        await createGroup(view, gate);

        await addPeer(view, ALICE);

        expect(view.result.current.realMembers.map((member) => member.recipientId)).toEqual([ALICE]);
        expect(view.result.current.peerError).toBe(
            'Added, but the invitation could not be sent. Remove them and add them again to retry.',
        );
    });

    it('invites again when a removed person is added back', async () => {
        const gate = makeGate();
        const control = makeControlTransport();
        const view = await renderReady(gate, control);
        await createGroup(view, gate);
        await addPeer(view, ALICE);
        act(() => view.result.current.removePeer(ALICE));

        act(() => view.result.current.reAddPeer(ALICE));

        await waitFor(() => expect(control.sent).toHaveLength(2));
        expect(control.sent[1].control).toMatchObject({ type: 'invite', revision: 2, members: [SELF, ALICE] });
    });

    it('sends no invitation when the relay returns a key that is not theirs', async () => {
        const gate = makeGate();
        const control = makeControlTransport();
        mocks.bundle_identity_key_bytes.mockReturnValue(key(0xee));
        const view = await renderReady(gate, control);
        await createGroup(view, gate);

        await addPeer(view, ALICE);

        expect(view.result.current.realMembers).toEqual([]);
        expect(control.sent).toEqual([]);
    });

    it('sends no invitation when it has no connection for one', async () => {
        const gate = makeGate();
        const view = await renderReady(gate);
        await createGroup(view, gate);

        await addPeer(view, ALICE);

        expect(view.result.current.realMembers.map((member) => member.recipientId)).toEqual([ALICE]);
        expect(view.result.current.peerError).toBeNull();
    });
});

describe('adding a person to a group with no origin', () => {
    it('adds them without an invitation and without an error', async () => {
        const gate = makeGate();
        const control = makeControlTransport();
        const warn = vi.spyOn(console, 'warn').mockImplementation(() => {});
        mocks.derive_group_id.mockImplementation(() => {
            throw new Error('BadInput');
        });
        const view = await renderReady(gate, control);
        await createGroup(view, gate);

        await addPeer(view, ALICE);

        expect(view.result.current.realMembers.map((member) => member.recipientId)).toEqual([ALICE]);
        expect(control.sent).toEqual([]);
        expect(view.result.current.peerError).toBeNull();
        warn.mockRestore();
    });
});
