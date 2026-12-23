import { beforeEach, describe, expect, test, vi } from 'vitest';
import { IDBFactory } from 'fake-indexeddb';

/**
 * A member the creator removed and then invited again. The core is replaced
 * by stand-ins at its boundary, as in group_invite_answer.test.ts: a bundle
 * is its owner's identity key, "sealing" keeps the plaintext readable, and
 * the group ID derivation mixes the creator's key with the salt. Both sides
 * run the real invitation and member-list code.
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
import { loadInviteState } from './group_invites';
import { loadPublishedMembers, publishMembers, removedAtRevision, storePublishedMembers } from './group_membership';
import { loadGroupOrigin, newGroupOrigin, saveGroupOrigin } from './group_origin';
import { addGroup, groupStateRecordId, loadGroupIndex } from './group_store';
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
const NEWCOMER = idOf(key(0x11));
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

/** This client receives a control message from the creator. */
const receive = (control: GroupControl) =>
    receiveGroupControl({ gate, selfRecipientId: SELF, control, senderKey: CREATOR_KEY, now: NOW });

/** The creator invites this client to a group whose members are then `members`; this client receives it. */
async function creatorInvites(members: string[]) {
    const creatorTransport = makeTransport();
    await inviteToGroup({
        gate: creatorGate,
        identity,
        selfRecipientId: CREATOR,
        groupId,
        members,
        recipientId: SELF,
        transport: creatorTransport,
    });
    const control = creatorTransport.sent[0].control as Extract<GroupControl, { type: 'invite' }>;
    const isKept = await receive(control);
    return { control, isKept };
}

/** The creator removes this client, leaving `members`; this client receives the new list. */
async function creatorRemoves(members: string[]) {
    const creatorTransport = makeTransport();
    await publishMembers({
        gate: creatorGate,
        identity,
        selfRecipientId: CREATOR,
        groupId,
        members,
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

/**
 * The creator makes "Book club", invites this client (revision 1), this
 * client joins, and the creator then removes it (revision 2).
 */
beforeEach(async () => {
    creatorGate = await openGate();
    gate = await openGate();
    transport = makeTransport();
    const made = newGroupOrigin(CREATOR);
    groupId = made.groupId;
    await saveGroupOrigin(creatorGate, groupId, made.origin);
    await addGroup(creatorGate, 'Book club', groupId);
    const first = await creatorInvites([CREATOR, OTHER, SELF]);
    await join(first.control.inviteId);
    await creatorRemoves([CREATOR, OTHER]);
    transport.sent.length = 0;
});

describe('an invitation to a group this client was removed from', () => {
    test('is kept, waiting for an answer', async () => {
        const { control, isKept } = await creatorInvites([CREATOR, OTHER, SELF]);

        expect(isKept).toBe(true);
        expect((await loadInviteState(gate)).pending.map((invite) => invite.inviteId)).toEqual([control.inviteId]);
    });

    test('is ignored when it is not newer than the list that removed this client', async () => {
        const { control } = await creatorInvites([CREATOR, OTHER, SELF]);
        await creatorRemoves([CREATOR, OTHER]);

        // The same invitation again, after a removal with a higher revision.
        const isKept = await receive({ ...control, inviteId: 'cd'.repeat(16) });

        expect(isKept).toBe(false);
        expect((await loadInviteState(gate)).pending).toEqual([]);
    });

    test('is ignored for a group this client holds and was not removed from', async () => {
        const again = await creatorInvites([CREATOR, OTHER, SELF]);
        await join(again.control.inviteId);

        const { isKept } = await creatorInvites([CREATOR, OTHER, SELF]);

        expect(isKept).toBe(false);
        expect((await loadInviteState(gate)).pending).toEqual([]);
    });
});

describe('joining again after being removed', () => {
    test('is no longer removed', async () => {
        const { control } = await creatorInvites([CREATOR, OTHER, SELF]);

        await join(control.inviteId);

        expect(await removedAtRevision(gate, groupId, SELF)).toBeNull();
    });

    test('holds the member list of the invitation at its revision', async () => {
        const { control } = await creatorInvites([CREATOR, OTHER, NEWCOMER, SELF]);

        await join(control.inviteId);

        expect(await loadPublishedMembers(gate, groupId)).toEqual({
            version: 1,
            revision: control.revision,
            members: [CREATOR, OTHER, NEWCOMER, SELF],
        });
        expect((await loadGroupOrigin(gate, groupId))?.revision).toBe(control.revision);
    });

    test('tells the creator and records the answer', async () => {
        const { control } = await creatorInvites([CREATOR, OTHER, SELF]);

        const outcome = await join(control.inviteId);

        expect(outcome).toBe('told');
        expect(transport.sent).toEqual([
            { recipientId: CREATOR, control: { type: 'join', groupId, inviteId: control.inviteId } },
        ]);
        expect((await loadInviteState(gate)).pending).toEqual([]);
    });

    test('opens the group and lists it once', async () => {
        await addGroup(gate, 'Another group');
        const { control } = await creatorInvites([CREATOR, OTHER, SELF]);

        await join(control.inviteId);

        const index = await loadGroupIndex(gate);
        expect(index.activeId).toBe(groupId);
        expect(index.groups.filter((group) => group.id === groupId)).toHaveLength(1);
    });

    test('keeps the group it already had', async () => {
        const held = await gate.get('session', groupStateRecordId(groupId));
        const { control } = await creatorInvites([CREATOR, OTHER, SELF]);

        await join(control.inviteId);

        expect(await gate.get('session', groupStateRecordId(groupId))).toEqual(held);
    });

    test('refuses an invitation that a newer removal has overtaken, and stays removed', async () => {
        const { control } = await creatorInvites([CREATOR, OTHER, SELF]);
        const removal = await creatorRemoves([CREATOR, OTHER]);

        await expect(join(control.inviteId)).rejects.toThrow();

        expect(await removedAtRevision(gate, groupId, SELF)).toBe(removal.revision);
        expect(transport.sent).toEqual([]);
    });

    test('refuses a waiting invitation that is not newer than the removal held', async () => {
        const { control } = await creatorInvites([CREATOR, OTHER, SELF]);
        // A removal at a higher revision, stored without the step that drops
        // the waiting invitation: joining checks the revision for itself.
        await storePublishedMembers(gate, groupId, {
            version: 1,
            revision: control.revision + 1,
            members: [CREATOR, OTHER],
        });

        await expect(join(control.inviteId)).rejects.toThrow('group already exists');

        expect(await removedAtRevision(gate, groupId, SELF)).toBe(control.revision + 1);
        expect(transport.sent).toEqual([]);
    });
});
