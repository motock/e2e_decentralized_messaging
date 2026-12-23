/**
 * What a received group control message does to what this client stores.
 *
 * The real invitation code runs over an in-memory stand-in for StorageGate.
 * The core is replaced at its boundary: the group ID derivation mixes the
 * creator's key with the salt.
 */

import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../../../core/bindings/wasm/pkg/index.js', () => ({
    derive_group_id: (creatorKey: Uint8Array, salt: Uint8Array) =>
        Uint8Array.from(salt, (byte, i) => byte ^ creatorKey[i + 1]),
}));

import { receiveGroupControl } from './group_control_inbox';
import type { GroupControl } from './group_control';
import { loadInviteState, saveInviteState, updateInviteState, withSentInvite, type InviteState } from './group_invites';

/** A 33-byte identity key: the type byte, then `fill` 32 times. */
function key(fill: number): Uint8Array {
    const bytes = new Uint8Array(33).fill(fill);
    bytes[0] = 0x05;
    return bytes;
}

const idOf = (bytes: Uint8Array) => btoa(String.fromCharCode(...bytes));
const hex = (bytes: Uint8Array) => Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join('');

const SELF = idOf(key(0x11));
const CREATOR_KEY = key(0x41);
const CREATOR = idOf(CREATOR_KEY);
const BOB_KEY = key(0x52);
const BOB = idOf(BOB_KEY);
const SALT = '0f'.repeat(16);
/** The ID the stand-in derivation gives a group CREATOR makes with SALT. */
const GROUP_ID = hex(Uint8Array.from({ length: 16 }, () => 0x0f ^ 0x41));
const INVITE_ID = 'ab'.repeat(16);
const NOW = 1_700_000_000_000;

function invite(overrides: Partial<Extract<GroupControl, { type: 'invite' }>> = {}): GroupControl {
    return {
        type: 'invite',
        groupId: GROUP_ID,
        salt: SALT,
        inviteId: INVITE_ID,
        revision: 1,
        name: 'Book club',
        members: [CREATOR, SELF],
        ...overrides,
    };
}

/** An in-memory StorageGate stand-in. */
function makeGate() {
    const records = new Map<string, unknown>();
    return {
        records,
        open: async () => {},
        get: vi.fn(async (store: string, id: string) => records.get(`${store}/${id}`) ?? null),
        put: vi.fn(async (store: string, id: string, value: unknown) => {
            records.set(`${store}/${id}`, value);
        }),
    };
}

type Gate = ReturnType<typeof makeGate>;

const receive = (gate: Gate, control: GroupControl, senderKey: Uint8Array) =>
    receiveGroupControl({ gate: gate as never, selfRecipientId: SELF, control, senderKey, now: NOW });

const stored = (gate: Gate) => loadInviteState(gate as never);

/** A gate that already holds an invitation this client sent to BOB. */
async function gateWithSentInvite() {
    const gate = makeGate();
    const empty: InviteState = { version: 1, pending: [], answered: [], sent: [] };
    await saveInviteState(gate as never, withSentInvite(empty, GROUP_ID, BOB, INVITE_ID));
    gate.put.mockClear();
    return gate;
}

let gate: Gate;

beforeEach(() => {
    gate = makeGate();
});

describe('an invitation', () => {
    it('is kept for the user to answer when its sender made the group', async () => {
        const isChanged = await receive(gate, invite(), CREATOR_KEY);

        expect(isChanged).toBe(true);
        expect((await stored(gate)).pending).toEqual([
            {
                groupId: GROUP_ID,
                salt: SALT,
                inviteId: INVITE_ID,
                revision: 1,
                name: 'Book club',
                members: [CREATOR, SELF],
                creatorId: CREATOR,
                receivedAt: NOW,
            },
        ]);
    });

    it('is ignored, and nothing is written, when its sender did not make the group', async () => {
        const isChanged = await receive(gate, invite({ members: [BOB, SELF] }), BOB_KEY);

        expect(isChanged).toBe(false);
        expect(gate.put).not.toHaveBeenCalled();
    });

    it('is ignored when it does not name this client', async () => {
        const isChanged = await receive(gate, invite({ members: [CREATOR, BOB] }), CREATOR_KEY);

        expect(isChanged).toBe(false);
        expect(gate.put).not.toHaveBeenCalled();
    });

    it('is ignored for a group this client is already in', async () => {
        gate.records.set('session/group-index', {
            version: 1,
            groups: [{ id: GROUP_ID, name: 'Book club', createdAt: 1 }],
            activeId: GROUP_ID,
        });

        const isChanged = await receive(gate, invite(), CREATOR_KEY);

        expect(isChanged).toBe(false);
        expect((await stored(gate)).pending).toEqual([]);
    });

    it('is ignored when the same one arrives again', async () => {
        await receive(gate, invite(), CREATOR_KEY);
        gate.put.mockClear();

        const isChanged = await receive(gate, invite(), CREATOR_KEY);

        expect(isChanged).toBe(false);
        expect(gate.put).not.toHaveBeenCalled();
    });

    it('replaces the one waiting when it carries a later revision', async () => {
        await receive(gate, invite(), CREATOR_KEY);
        const laterId = 'cd'.repeat(16);

        const isChanged = await receive(gate, invite({ revision: 2, inviteId: laterId }), CREATOR_KEY);

        expect(isChanged).toBe(true);
        expect((await stored(gate)).pending.map((pending) => pending.inviteId)).toEqual([laterId]);
    });

    it('rejects when it cannot be stored', async () => {
        gate.put.mockRejectedValueOnce(new Error('disk full'));

        await expect(receive(gate, invite(), CREATOR_KEY)).rejects.toThrow('disk full');
    });
});

describe('an answer to an invitation this client sent', () => {
    it('marks the invitation joined when the invited person joins', async () => {
        gate = await gateWithSentInvite();

        const isChanged = await receive(gate, { type: 'join', groupId: GROUP_ID, inviteId: INVITE_ID }, BOB_KEY);

        expect(isChanged).toBe(true);
        expect((await stored(gate)).sent).toEqual([
            { groupId: GROUP_ID, recipientId: BOB, inviteId: INVITE_ID, status: 'joined' },
        ]);
    });

    it('marks the invitation declined when the invited person declines', async () => {
        gate = await gateWithSentInvite();

        await receive(gate, { type: 'decline', groupId: GROUP_ID, inviteId: INVITE_ID }, BOB_KEY);

        expect((await stored(gate)).sent[0].status).toBe('declined');
    });

    it('is ignored when it comes from someone other than the invited person', async () => {
        gate = await gateWithSentInvite();

        const isChanged = await receive(gate, { type: 'join', groupId: GROUP_ID, inviteId: INVITE_ID }, CREATOR_KEY);

        expect(isChanged).toBe(false);
        expect((await stored(gate)).sent[0].status).toBe('invited');
    });

    it('is ignored when it names an invitation that was never sent', async () => {
        gate = await gateWithSentInvite();

        const isChanged = await receive(gate, { type: 'join', groupId: GROUP_ID, inviteId: 'ef'.repeat(16) }, BOB_KEY);

        expect(isChanged).toBe(false);
        expect(gate.put).not.toHaveBeenCalled();
    });

    it('is ignored the second time', async () => {
        gate = await gateWithSentInvite();
        await receive(gate, { type: 'join', groupId: GROUP_ID, inviteId: INVITE_ID }, BOB_KEY);

        const isChanged = await receive(gate, { type: 'decline', groupId: GROUP_ID, inviteId: INVITE_ID }, BOB_KEY);

        expect(isChanged).toBe(false);
        expect((await stored(gate)).sent[0].status).toBe('joined');
    });
});

describe('any other control message', () => {
    it('is recorded against the invitation when the invited person leaves', async () => {
        gate = await gateWithSentInvite();

        const isChanged = await receive(gate, { type: 'leave', groupId: GROUP_ID, inviteId: INVITE_ID }, BOB_KEY);

        expect(isChanged).toBe(true);
        expect((await stored(gate)).sent).toEqual([
            { groupId: GROUP_ID, recipientId: BOB, inviteId: INVITE_ID, status: 'left' },
        ]);
    });
});

describe('changing the stored invitations', () => {
    const sentTo = (recipientId: string) => (state: InviteState) =>
        withSentInvite(state, GROUP_ID, recipientId, INVITE_ID);

    it('keeps both of two changes that overlap', async () => {
        await Promise.all([
            updateInviteState(gate as never, sentTo(BOB)),
            updateInviteState(gate as never, sentTo(CREATOR)),
        ]);

        expect((await stored(gate)).sent.map((sent) => sent.recipientId)).toEqual([BOB, CREATOR]);
    });

    it('resolves with the state it stored', async () => {
        const state = await updateInviteState(gate as never, sentTo(BOB));

        expect(state).toEqual(await stored(gate));
    });

    it('writes nothing when the change returns the state it was given', async () => {
        await updateInviteState(gate as never, (state) => state);

        expect(gate.put).not.toHaveBeenCalled();
    });

    it('still makes the next change after one fails', async () => {
        gate.put.mockRejectedValueOnce(new Error('disk full'));
        const failed = updateInviteState(gate as never, sentTo(BOB));

        const next = updateInviteState(gate as never, sentTo(CREATOR));

        await expect(failed).rejects.toThrow('disk full');
        expect((await next).sent.map((sent) => sent.recipientId)).toEqual([CREATOR]);
    });
});
