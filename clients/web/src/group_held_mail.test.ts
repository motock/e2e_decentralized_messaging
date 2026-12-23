import { beforeEach, describe, expect, test, vi } from 'vitest';

/**
 * Group mail kept while an invitation waits for an answer. Only the group ID
 * derivation of the core is reachable from here, and it is a stand-in.
 */
vi.mock('../../../core/bindings/wasm/pkg/index.js', () => ({
    derive_group_id: (creatorKey: Uint8Array, salt: Uint8Array) =>
        Uint8Array.from(salt, (byte, i) => byte ^ creatorKey[i + 1]),
}));

import { holdGroupMail, MAX_HELD_PER_GROUP, takeHeldGroupMail } from './group_held_mail';
import { saveInviteState, type PendingInvite } from './group_invites';

/** A 33-byte identity key: the type byte, then `fill` 32 times. */
function key(fill: number): Uint8Array {
    const bytes = new Uint8Array(33).fill(fill);
    bytes[0] = 0x05;
    return bytes;
}

const idOf = (bytes: Uint8Array) => btoa(String.fromCharCode(...bytes));

const SELF = idOf(key(0x11));
const CREATOR = idOf(key(0x52));
const INVITED_GROUP = '4e'.repeat(16);
const OTHER_GROUP = '5f'.repeat(16);

const inviteTo = (groupId: string): PendingInvite => ({
    groupId,
    salt: 'aa'.repeat(16),
    inviteId: 'ab'.repeat(16),
    revision: 1,
    name: 'Invited group',
    members: [CREATOR, SELF],
    creatorId: CREATOR,
    receivedAt: 1,
});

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

let gate: ReturnType<typeof makeGate>;

const setInvites = (groupIds: string[]) =>
    saveInviteState(gate as never, { version: 1, pending: groupIds.map(inviteTo), answered: [], sent: [] });
/** Make `groupIds` the groups this client holds. */
const setHeldGroups = (groupIds: string[]) =>
    gate.records.set('session/group-index', {
        version: 1,
        groups: groupIds.map((id) => ({ id, name: 'Group', createdAt: 1 })),
        activeId: groupIds[0] ?? null,
    });
const hold = (groupId: string, envelope: number[]) => holdGroupMail(gate as never, groupId, Uint8Array.from(envelope));
const take = () => takeHeldGroupMail(gate as never);
const heldCount = () => ((gate.records.get('session/group-held-mail') as { held: unknown[] } | undefined)?.held ?? []).length;

beforeEach(async () => {
    gate = makeGate();
    setHeldGroups([]);
    await setInvites([INVITED_GROUP]);
    gate.put.mockClear();
});

describe('keeping mail for a group this client does not hold', () => {
    test('keeps it when an invitation to that group is waiting', async () => {
        expect(await hold(INVITED_GROUP, [1, 2, 3])).toBe('held');
        expect(heldCount()).toBe(1);
    });

    test('does not keep it, and writes nothing, without an invitation to that group', async () => {
        expect(await hold(OTHER_GROUP, [1, 2, 3])).toBe('not-invited');
        expect(gate.put).not.toHaveBeenCalled();
    });

    test('keeps the same envelope once', async () => {
        await hold(INVITED_GROUP, [1, 2, 3]);

        expect(await hold(INVITED_GROUP, [1, 2, 3])).toBe('held');
        expect(heldCount()).toBe(1);
    });

    test('keeps as many as the limit for one group', async () => {
        for (let i = 0; i < MAX_HELD_PER_GROUP - 1; i++) await hold(INVITED_GROUP, [i]);

        expect(await hold(INVITED_GROUP, [200])).toBe('held');
        expect(heldCount()).toBe(MAX_HELD_PER_GROUP);
    });

    test('does not keep one more than the limit for one group', async () => {
        for (let i = 0; i < MAX_HELD_PER_GROUP; i++) await hold(INVITED_GROUP, [i]);

        expect(await hold(INVITED_GROUP, [200])).toBe('full');
        expect(heldCount()).toBe(MAX_HELD_PER_GROUP);
    });

    test('counts the limit for each group on its own', async () => {
        await setInvites([INVITED_GROUP, OTHER_GROUP]);
        for (let i = 0; i < MAX_HELD_PER_GROUP; i++) await hold(INVITED_GROUP, [i]);

        expect(await hold(OTHER_GROUP, [200])).toBe('held');
    });

    test('keeps both when two arrive at once', async () => {
        await Promise.all([hold(INVITED_GROUP, [1]), hold(INVITED_GROUP, [2])]);

        expect(heldCount()).toBe(2);
    });

    test('rejects when it cannot be stored', async () => {
        gate.put.mockRejectedValueOnce(new Error('disk full'));

        await expect(hold(INVITED_GROUP, [1])).rejects.toThrow('disk full');
    });
});

describe('taking kept mail back', () => {
    test('gives nothing, and writes nothing, when nothing is kept', async () => {
        expect(await take()).toBeNull();
        expect(gate.put).not.toHaveBeenCalled();
    });

    test('gives nothing while the invitation is still waiting, and keeps the mail', async () => {
        await hold(INVITED_GROUP, [1, 2, 3]);

        expect(await take()).toBeNull();
        expect(heldCount()).toBe(1);
    });

    test('gives the envelope back once this client holds the group', async () => {
        await hold(INVITED_GROUP, [1, 2, 3]);
        await setInvites([]);
        setHeldGroups([INVITED_GROUP]);

        expect(await take()).toEqual(Uint8Array.from([1, 2, 3]));
    });

    test('gives each envelope back once, oldest first', async () => {
        await hold(INVITED_GROUP, [1]);
        await hold(INVITED_GROUP, [2]);
        setHeldGroups([INVITED_GROUP]);

        expect([await take(), await take(), await take()]).toEqual([Uint8Array.from([1]), Uint8Array.from([2]), null]);
    });

    test('forgets mail for a group whose invitation was declined', async () => {
        await hold(INVITED_GROUP, [1, 2, 3]);
        await setInvites([]);

        expect(await take()).toBeNull();
        expect(heldCount()).toBe(0);
    });

    test('keeps mail for a group still invited to while giving back another', async () => {
        await setInvites([INVITED_GROUP, OTHER_GROUP]);
        await hold(OTHER_GROUP, [9]);
        await hold(INVITED_GROUP, [1]);
        setHeldGroups([INVITED_GROUP]);

        expect(await take()).toEqual(Uint8Array.from([1]));
        expect(heldCount()).toBe(1);
    });

    test('ignores a stored entry that is not an envelope for a group', async () => {
        gate.records.set('session/group-held-mail', { version: 1, held: [{ groupId: 'nope', envelope: 'AQ==' }, null, 7] });
        setHeldGroups([INVITED_GROUP]);

        expect(await take()).toBeNull();
    });

    test('gives nothing for an envelope that is not base64', async () => {
        gate.records.set('session/group-held-mail', { version: 1, held: [{ groupId: INVITED_GROUP, envelope: '***' }] });
        setHeldGroups([INVITED_GROUP]);

        expect(await take()).toBeNull();
        expect(heldCount()).toBe(0);
    });
});
