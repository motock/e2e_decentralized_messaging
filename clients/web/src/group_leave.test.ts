import { beforeEach, describe, expect, test, vi } from 'vitest';
import { IDBFactory } from 'fake-indexeddb';

/**
 * A member leaving a group, and being invited back. The core is replaced by
 * stand-ins at its boundary, as in group_invite_answer.test.ts: a bundle is
 * its owner's identity key, "sealing" keeps the plaintext readable, and the
 * group ID derivation mixes the creator's key with the salt. Both sides run
 * the real invitation and member-list code.
 */
vi.mock('../../../core/bindings/wasm/pkg/index.js', () => ({
    derive_group_id: (creatorKey: Uint8Array, salt: Uint8Array) => {
        if (creatorKey.length !== 33 || salt.length !== 16) throw new Error('BadInput');
        return Uint8Array.from(salt, (byte, i) => byte ^ creatorKey[i + 1]);
    },
    bundle_identity_key_bytes: (bundle: Uint8Array) => bundle.slice(),
    establish_session_from_bundle: () => ({}),
    encrypt_message_sealed: (_session: unknown, plaintext: Uint8Array) => plaintext.slice(),
    IdentityHandle: class {},
}));

import { decodeGroupControl, type GroupControl } from './group_control';
import { receiveGroupControl } from './group_control_inbox';
import { joinInvitedGroup } from './group_invite_answer';
import { inviteToGroup } from './group_invite_send';
import { loadInviteState, saveInviteState } from './group_invites';
import {
    departedAtRevision,
    groupLeftRecordId,
    leaveGroup,
    loadLeftGroup,
    validatedLeftGroup,
} from './group_leave';
import { publishMembers } from './group_membership';
import { newGroupOrigin, saveGroupOrigin } from './group_origin';
import { addGroup, loadGroupIndex } from './group_store';
import { StorageGate } from './storage';

/** A 33-byte identity key: the type byte, then `fill` 32 times. */
function key(fill: number): Uint8Array {
    const bytes = new Uint8Array(33).fill(fill);
    bytes[0] = 0x05;
    return bytes;
}

const idOf = (bytes: Uint8Array) => btoa(String.fromCharCode(...bytes));

const CREATOR_KEY = key(0x21);
const CREATOR = idOf(CREATOR_KEY);
const SELF_KEY = key(0x42);
const SELF = idOf(SELF_KEY);
const OTHER = idOf(key(0x63));
const identity = {} as never;
const NOW = 1_700_000_000_000;

async function openGate(): Promise<StorageGate> {
    const gate = new StorageGate({ indexedDB: new IDBFactory(), keyBytes: new Uint8Array(32).fill(7) });
    await gate.open();
    return gate;
}

/** A relay that holds a bundle for every key and records what it is sent. */
function makeTransport() {
    const sent: { recipientId: string; control: GroupControl | null }[] = [];
    return {
        sent,
        lookupPrekey: vi.fn(async (recipientId: string) => Uint8Array.from(atob(recipientId), (char) => char.charCodeAt(0))),
        sendEnvelope: vi.fn(async (recipientId: string, envelope: Uint8Array) => {
            sent.push({ recipientId, control: decodeGroupControl(envelope) });
        }),
    };
}

let creatorGate: StorageGate;
let gate: StorageGate;
let transport: ReturnType<typeof makeTransport>;
let groupId: string;
let joinedInviteId: string;

/** This client receives a control message from the creator. */
const receive = (control: GroupControl) =>
    receiveGroupControl({ gate, selfRecipientId: SELF, control, senderKey: CREATOR_KEY, now: NOW });

/** The creator invites this client; this client receives the invitation. */
async function creatorInvites() {
    const creatorTransport = makeTransport();
    await inviteToGroup({
        gate: creatorGate,
        identity,
        selfRecipientId: CREATOR,
        groupId,
        members: [CREATOR, OTHER, SELF],
        recipientId: SELF,
        transport: creatorTransport,
    });
    const control = creatorTransport.sent[0].control as Extract<GroupControl, { type: 'invite' }>;
    const isKept = await receive(control);
    return { control, isKept };
}

/** The creator removes this client; this client receives the new list. */
async function creatorRemoves() {
    const creatorTransport = makeTransport();
    await publishMembers({
        gate: creatorGate,
        identity,
        selfRecipientId: CREATOR,
        groupId,
        members: [CREATOR, OTHER],
        recipients: [SELF],
        isNewRevision: true,
        transport: creatorTransport,
    });
    const control = creatorTransport.sent[0].control as Extract<GroupControl, { type: 'members' }>;
    await receive(control);
    return control;
}

const join = (inviteId: string) =>
    joinInvitedGroup({ gate, identity, selfRecipientId: SELF, groupId, inviteId, transport });

const leave = (overrides: { gate?: StorageGate; selfRecipientId?: string; groupId?: string } = {}) =>
    leaveGroup({ gate, identity, selfRecipientId: SELF, groupId, transport, ...overrides });

/** The creator makes "Book club", invites this client (revision 1), and this client joins. */
beforeEach(async () => {
    creatorGate = await openGate();
    gate = await openGate();
    transport = makeTransport();
    const made = newGroupOrigin(CREATOR);
    groupId = made.groupId;
    await saveGroupOrigin(creatorGate, groupId, made.origin);
    await addGroup(creatorGate, 'Book club', groupId);
    const first = await creatorInvites();
    joinedInviteId = first.control.inviteId;
    await join(joinedInviteId);
    transport.sent.length = 0;
});

describe('leaving a group', () => {
    test('tells the creator, with the invitation this client joined by', async () => {
        const outcome = await leave();

        expect(outcome).toBe('told');
        expect(transport.sent).toEqual([
            { recipientId: CREATOR, control: { type: 'leave', groupId, inviteId: joinedInviteId } },
        ]);
    });

    test('names the invitation it joined by last, after leaving and coming back', async () => {
        await leave();
        const again = await creatorInvites();
        await join(again.control.inviteId);
        transport.sent.length = 0;

        await leave();

        expect(transport.sent).toEqual([
            { recipientId: CREATOR, control: { type: 'leave', groupId, inviteId: again.control.inviteId } },
        ]);
    });

    test('records that it left, at the revision the group had', async () => {
        await leave();

        expect(await loadLeftGroup(gate, groupId)).toEqual({ version: 1, revision: 1, isCreatorTold: true });
    });

    test('keeps the group in the list', async () => {
        await leave();

        expect((await loadGroupIndex(gate)).groups.map((group) => group.id)).toEqual([groupId]);
    });

    test('has left even when the creator could not be told', async () => {
        transport.sendEnvelope.mockRejectedValueOnce(new Error('offline'));

        const outcome = await leave();

        expect(outcome).toBe('not-told');
        expect(await loadLeftGroup(gate, groupId)).toEqual({ version: 1, revision: 1, isCreatorTold: false });
    });

    test('tells the creator when asked again after it could not', async () => {
        transport.sendEnvelope.mockRejectedValueOnce(new Error('offline'));
        await leave();

        const outcome = await leave();

        expect(outcome).toBe('told');
        expect(transport.sent).toHaveLength(1);
        expect(await loadLeftGroup(gate, groupId)).toEqual({ version: 1, revision: 1, isCreatorTold: true });
    });

    test('has left, with the creator not told, when the invitation it joined by is no longer known', async () => {
        await saveInviteState(gate, { version: 1, pending: [], answered: [], sent: [] });

        const outcome = await leave();

        expect(outcome).toBe('not-told');
        expect(transport.sent).toEqual([]);
        expect((await loadLeftGroup(gate, groupId))?.isCreatorTold).toBe(false);
    });

    test('refuses a group this client holds no origin for, and records nothing', async () => {
        const other = 'ee'.repeat(16);
        await addGroup(gate, 'Made here', other);

        await expect(leave({ groupId: other })).rejects.toThrow('unknown group');

        expect(await loadLeftGroup(gate, other)).toBeNull();
        expect(transport.sent).toEqual([]);
    });

    test('refuses something that is not a group ID', async () => {
        await expect(leave({ groupId: 'not-a-group' })).rejects.toThrow('unknown group');

        expect(transport.sent).toEqual([]);
    });

    test('refuses the creator of the group, and records nothing', async () => {
        await expect(leave({ gate: creatorGate, selfRecipientId: CREATOR })).rejects.toThrow(
            'the creator of a group cannot leave it',
        );

        expect(await loadLeftGroup(creatorGate, groupId)).toBeNull();
        expect(transport.sent).toEqual([]);
    });
});

describe('a stored record of leaving', () => {
    test('is not believed when it is damaged', () => {
        expect(validatedLeftGroup({ version: 1, revision: 0, isCreatorTold: true })).toBeNull();
        expect(validatedLeftGroup({ version: 1, revision: 1 })).toBeNull();
        expect(validatedLeftGroup({ version: 2, revision: 1, isCreatorTold: true })).toBeNull();
        expect(validatedLeftGroup(null)).toBeNull();
    });

    test('counts as not having left when it is damaged', async () => {
        await gate.put('session', groupLeftRecordId(groupId), { version: 1, revision: 'one', isCreatorTold: true });

        expect(await loadLeftGroup(gate, groupId)).toBeNull();
        expect(await departedAtRevision(gate, groupId, SELF)).toBeNull();
    });
});

describe('when this client stopped being in a group', () => {
    test('is never, for a group it is in', async () => {
        expect(await departedAtRevision(gate, groupId, SELF)).toBeNull();
    });

    test('is the revision it left at', async () => {
        await leave();

        expect(await departedAtRevision(gate, groupId, SELF)).toBe(1);
    });

    test('is the later revision when the creator removed it after it left', async () => {
        await leave();
        const removal = await creatorRemoves();

        expect(await departedAtRevision(gate, groupId, SELF)).toBe(removal.revision);
    });
});

describe('an invitation to a group this client left', () => {
    test('is ignored when it is not newer than the group was when this client left', async () => {
        const { control } = await creatorInvites();
        await gate.put('session', groupLeftRecordId(groupId), {
            version: 1,
            revision: control.revision,
            isCreatorTold: true,
        });

        const isKept = await receive({ ...control, inviteId: 'cd'.repeat(16) });

        expect(isKept).toBe(false);
        expect((await loadInviteState(gate)).pending).toEqual([]);
    });

    test('is kept when it is newer', async () => {
        await leave();

        const { control, isKept } = await creatorInvites();

        expect(isKept).toBe(true);
        expect((await loadInviteState(gate)).pending.map((invite) => invite.inviteId)).toEqual([control.inviteId]);
    });

    test('once joined, this client has no longer left', async () => {
        await leave();
        const { control } = await creatorInvites();

        await join(control.inviteId);

        expect(await loadLeftGroup(gate, groupId)).toBeNull();
        expect(await departedAtRevision(gate, groupId, SELF)).toBeNull();
    });

    test('cannot be joined when it is not newer than the leave held', async () => {
        await leave();
        const { control } = await creatorInvites();
        await gate.put('session', groupLeftRecordId(groupId), {
            version: 1,
            revision: control.revision,
            isCreatorTold: true,
        });

        await expect(join(control.inviteId)).rejects.toThrow('group already exists');

        expect(await loadLeftGroup(gate, groupId)).not.toBeNull();
    });
});
