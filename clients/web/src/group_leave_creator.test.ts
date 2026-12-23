import { beforeEach, describe, expect, test, vi } from 'vitest';

/**
 * What a group's creator does with the news that someone left: it is recorded
 * against the invitation that person was sent, on the same terms as an answer.
 * Only the group ID derivation of the core is needed, and it is a stand-in.
 */
vi.mock('../../../core/bindings/wasm/pkg/index.js', () => ({
    derive_group_id: (creatorKey: Uint8Array, salt: Uint8Array) =>
        Uint8Array.from(salt, (byte, i) => byte ^ creatorKey[i + 1]),
}));

import type { GroupControl } from './group_control';
import { receiveGroupControl } from './group_control_inbox';
import {
    loadInviteState,
    saveInviteState,
    validatedInviteState,
    withAnswer,
    withLeave,
    withoutSentInvite,
    withSentInvite,
    type InviteState,
} from './group_invites';

/** A 33-byte identity key: the type byte, then `fill` 32 times. */
function key(fill: number): Uint8Array {
    const bytes = new Uint8Array(33).fill(fill);
    bytes[0] = 0x05;
    return bytes;
}

const idOf = (bytes: Uint8Array) => btoa(String.fromCharCode(...bytes));

const SELF = idOf(key(0x11));
const BOB_KEY = key(0x52);
const BOB = idOf(BOB_KEY);
const CAROL_KEY = key(0x63);
const CAROL = idOf(CAROL_KEY);
const GROUP_ID = '4e'.repeat(16);
const OTHER_GROUP_ID = '5f'.repeat(16);
const INVITE_ID = 'ab'.repeat(16);
const OTHER_INVITE_ID = 'cd'.repeat(16);
const NOW = 1_700_000_000_000;

const EMPTY: InviteState = { version: 1, pending: [], answered: [], sent: [] };
const leaveOf = (change: Partial<{ groupId: string; inviteId: string }> = {}): GroupControl => ({
    type: 'leave',
    groupId: GROUP_ID,
    inviteId: INVITE_ID,
    ...change,
});
const joinOf = (): GroupControl => ({ type: 'join', groupId: GROUP_ID, inviteId: INVITE_ID });
const declineOf = (): GroupControl => ({ type: 'decline', groupId: GROUP_ID, inviteId: INVITE_ID });

/** BOB was invited to the group. */
const invited = () => withSentInvite(EMPTY, GROUP_ID, BOB, INVITE_ID);
/** BOB was invited and joined. */
const joined = () => withAnswer(invited(), joinOf(), BOB);

describe('the state after someone says they left', () => {
    test('marks a person who joined as left', () => {
        expect(withLeave(joined(), leaveOf(), BOB).sent).toEqual([
            { groupId: GROUP_ID, recipientId: BOB, inviteId: INVITE_ID, status: 'left' },
        ]);
    });

    test('marks a person still shown as invited as left', () => {
        expect(withLeave(invited(), leaveOf(), BOB).sent[0].status).toBe('left');
    });

    test('is unchanged for a person who declined', () => {
        const declined = withAnswer(invited(), declineOf(), BOB);

        expect(withLeave(declined, leaveOf(), BOB)).toBe(declined);
    });

    test('is unchanged the second time', () => {
        const left = withLeave(joined(), leaveOf(), BOB);

        expect(withLeave(left, leaveOf(), BOB)).toBe(left);
    });

    test('is unchanged when someone else sends the invite ID', () => {
        const state = joined();

        expect(withLeave(state, leaveOf(), CAROL)).toBe(state);
    });

    test('is unchanged for another invite ID', () => {
        const state = joined();

        expect(withLeave(state, leaveOf({ inviteId: OTHER_INVITE_ID }), BOB)).toBe(state);
    });

    test('is unchanged for another group', () => {
        const state = joined();

        expect(withLeave(state, leaveOf({ groupId: OTHER_GROUP_ID }), BOB)).toBe(state);
    });

    test('is unchanged for a message that is not a leave', () => {
        const state = invited();

        expect(withLeave(state, joinOf(), BOB)).toBe(state);
    });

    test('leaves the other invitations as they were', () => {
        const both = withSentInvite(joined(), GROUP_ID, CAROL, OTHER_INVITE_ID);

        expect(withLeave(both, leaveOf(), BOB).sent[1]).toEqual({
            groupId: GROUP_ID,
            recipientId: CAROL,
            inviteId: OTHER_INVITE_ID,
            status: 'invited',
        });
    });
});

describe('a leave once it is recorded', () => {
    test('survives being stored and read', () => {
        const left = withLeave(joined(), leaveOf(), BOB);

        expect(validatedInviteState(JSON.parse(JSON.stringify(left))).sent[0].status).toBe('left');
    });

    test('is not undone by a late join', () => {
        const left = withLeave(invited(), leaveOf(), BOB);

        expect(withAnswer(left, joinOf(), BOB)).toBe(left);
    });
});

describe('forgetting an invitation this client sent', () => {
    test('removes the invitation with that ID for that group', () => {
        const both = withSentInvite(joined(), GROUP_ID, CAROL, OTHER_INVITE_ID);

        expect(withoutSentInvite(both, GROUP_ID, INVITE_ID).sent.map((sent) => sent.recipientId)).toEqual([CAROL]);
    });

    test('is unchanged when no invitation has that ID', () => {
        const state = joined();

        expect(withoutSentInvite(state, GROUP_ID, OTHER_INVITE_ID)).toBe(state);
    });

    test('is unchanged when the ID belongs to another group', () => {
        const state = joined();

        expect(withoutSentInvite(state, OTHER_GROUP_ID, INVITE_ID)).toBe(state);
    });
});

describe('a leave arriving in the mail', () => {
    /** An in-memory StorageGate stand-in. */
    function makeGate() {
        const records = new Map<string, unknown>();
        return {
            open: async () => {},
            get: vi.fn(async (store: string, id: string) => records.get(`${store}/${id}`) ?? null),
            put: vi.fn(async (store: string, id: string, value: unknown) => {
                records.set(`${store}/${id}`, value);
            }),
        };
    }

    let gate: ReturnType<typeof makeGate>;

    const receive = (control: GroupControl, senderKey: Uint8Array) =>
        receiveGroupControl({ gate: gate as never, selfRecipientId: SELF, control, senderKey, now: NOW });

    beforeEach(async () => {
        gate = makeGate();
        await saveInviteState(gate as never, joined());
        gate.put.mockClear();
    });

    test('is recorded when it comes from the person who joined', async () => {
        const isChanged = await receive(leaveOf(), BOB_KEY);

        expect(isChanged).toBe(true);
        expect((await loadInviteState(gate as never)).sent[0].status).toBe('left');
    });

    test('is ignored, and nothing is written, when it comes from someone else', async () => {
        const isChanged = await receive(leaveOf(), CAROL_KEY);

        expect(isChanged).toBe(false);
        expect(gate.put).not.toHaveBeenCalled();
    });

    test('is ignored, and nothing is written, for an invitation this client never sent', async () => {
        const isChanged = await receive(leaveOf({ inviteId: OTHER_INVITE_ID }), BOB_KEY);

        expect(isChanged).toBe(false);
        expect(gate.put).not.toHaveBeenCalled();
    });

    test('is ignored the second time', async () => {
        await receive(leaveOf(), BOB_KEY);
        gate.put.mockClear();

        const isChanged = await receive(leaveOf(), BOB_KEY);

        expect(isChanged).toBe(false);
        expect(gate.put).not.toHaveBeenCalled();
    });

    test('rejects when it cannot be stored', async () => {
        gate.put.mockRejectedValueOnce(new Error('disk full'));

        await expect(receive(leaveOf(), BOB_KEY)).rejects.toThrow('disk full');
    });
});
