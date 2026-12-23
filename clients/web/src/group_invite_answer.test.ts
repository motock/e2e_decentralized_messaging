import { beforeEach, describe, expect, test, vi } from 'vitest';
import { IDBFactory } from 'fake-indexeddb';

/**
 * The core is replaced by stand-ins at its boundary. A bundle is its owner's
 * identity key; "sealing" keeps the plaintext readable so a test can decode
 * what was sent. The group ID derivation mixes the creator's key with the
 * salt, so an ID matches only the key and salt it was made from.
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
import { declineInvite, joinInvitedGroup } from './group_invite_answer';
import { inviteToGroup } from './group_invite_send';
import { loadInviteState } from './group_invites';
import { groupOriginRecordId, loadGroupOrigin, newGroupOrigin, saveGroupOrigin } from './group_origin';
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
const OTHER_KEY = key(0x63);
const OTHER = idOf(OTHER_KEY);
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

type Transport = ReturnType<typeof makeTransport>;

let creatorGate: StorageGate;
let gate: StorageGate;
let transport: Transport;
let groupId: string;
let inviteId: string;

/**
 * The creator makes "Book club" with OTHER and invites this client; this
 * client receives the invitation. Uses the real code on both sides.
 */
beforeEach(async () => {
    creatorGate = await openGate();
    gate = await openGate();
    transport = makeTransport();
    const made = newGroupOrigin(CREATOR);
    groupId = made.groupId;
    await saveGroupOrigin(creatorGate, groupId, made.origin);
    await addGroup(creatorGate, 'Book club', groupId);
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
    const control = creatorTransport.sent[0].control!;
    inviteId = (control as { inviteId: string }).inviteId;
    await receiveGroupControl({ gate, selfRecipientId: SELF, control, senderKey: CREATOR_KEY, now: NOW });
});

const answer = () => ({ gate, identity, selfRecipientId: SELF, groupId, inviteId, transport });

/** Hand the creator the answer this client sent, as the 1:1 session would. */
const creatorReceives = (control: GroupControl) =>
    receiveGroupControl({ gate: creatorGate, selfRecipientId: CREATOR, control, senderKey: SELF_KEY, now: NOW });

describe('joining a group from an invitation', () => {
    test('lists the group under the invitation\'s name and ID, and opens it', async () => {
        await joinInvitedGroup(answer());

        const index = await loadGroupIndex(gate);
        expect(index.groups.map((group) => ({ id: group.id, name: group.name }))).toEqual([
            { id: groupId, name: 'Book club' },
        ]);
        expect(index.activeId).toBe(groupId);
    });

    test('stores every other member with the key their recipient ID is', async () => {
        await joinInvitedGroup(answer());

        expect(await gate.get('session', groupStateRecordId(groupId))).toEqual({
            members: [
                { recipientId: CREATOR, publicBytes: Array.from(CREATOR_KEY) },
                { recipientId: OTHER, publicBytes: Array.from(OTHER_KEY) },
            ],
        });
    });

    test('stores where the group came from, at the invitation\'s revision', async () => {
        await joinInvitedGroup(answer());

        expect(await loadGroupOrigin(gate, groupId)).toMatchObject({ creatorId: CREATOR, revision: 1 });
    });

    test('stops holding the invitation', async () => {
        await joinInvitedGroup(answer());

        expect((await loadInviteState(gate)).pending).toEqual([]);
    });

    test('tells the creator, naming the group and the invitation', async () => {
        const outcome = await joinInvitedGroup(answer());

        expect(outcome).toBe('told');
        expect(transport.sent).toEqual([{ recipientId: CREATOR, control: { type: 'join', groupId, inviteId } }]);
    });

    test('makes the creator record the invitation as joined', async () => {
        await joinInvitedGroup(answer());

        await creatorReceives(transport.sent[0].control!);

        expect((await loadInviteState(creatorGate)).sent).toEqual([
            { groupId, recipientId: SELF, inviteId, status: 'joined' },
        ]);
    });

    test('still joins, and says the creator was not told, when the answer cannot be sent', async () => {
        transport.sendEnvelope.mockRejectedValueOnce(new Error('relay refused'));

        const outcome = await joinInvitedGroup(answer());

        expect(outcome).toBe('not-told');
        expect((await loadGroupIndex(gate)).activeId).toBe(groupId);
    });

    test('refuses an invitation this client is not holding, storing and sending nothing', async () => {
        await expect(joinInvitedGroup({ ...answer(), inviteId: 'ef'.repeat(16) })).rejects.toThrow('unknown invitation');

        expect((await loadGroupIndex(gate)).groups).toEqual([]);
        expect(transport.sent).toEqual([]);
    });

    test('refuses the same invitation a second time', async () => {
        await joinInvitedGroup(answer());

        await expect(joinInvitedGroup(answer())).rejects.toThrow('unknown invitation');
    });

    test('refuses a stored invitation whose salt no longer derives the group ID, and keeps it waiting', async () => {
        const state = await loadInviteState(gate);
        await gate.put('session', 'group-invites', {
            ...state,
            pending: [{ ...state.pending[0], salt: 'ee'.repeat(16) }],
        });

        await expect(joinInvitedGroup(answer())).rejects.toThrow('the origin does not belong to this group');

        expect((await loadGroupIndex(gate)).groups).toEqual([]);
        expect((await loadInviteState(gate)).pending).toHaveLength(1);
        expect(transport.sent).toEqual([]);
    });

    test('refuses a group this client already holds, and keeps the invitation waiting', async () => {
        await addGroup(gate, 'Already here', groupId);

        await expect(joinInvitedGroup(answer())).rejects.toThrow('group already exists');

        expect((await loadInviteState(gate)).pending).toHaveLength(1);
        expect(transport.sent).toEqual([]);
    });

    test('writes nothing over a group this client already holds', async () => {
        await addGroup(gate, 'Already here', groupId);
        const held = { members: [], blob: [1, 2, 3] };
        await gate.put('session', groupStateRecordId(groupId), held);

        await expect(joinInvitedGroup(answer())).rejects.toThrow('group already exists');

        expect(await gate.get('session', groupStateRecordId(groupId))).toEqual(held);
        expect(await gate.get('session', groupOriginRecordId(groupId))).toBeNull();
    });
});

describe('declining an invitation', () => {
    test('stores nothing about the group', async () => {
        await declineInvite(answer());

        expect((await loadGroupIndex(gate)).groups).toEqual([]);
        expect(await gate.get('session', groupOriginRecordId(groupId))).toBeNull();
        expect(await gate.get('session', groupStateRecordId(groupId))).toBeNull();
    });

    test('stops holding the invitation', async () => {
        await declineInvite(answer());

        expect((await loadInviteState(gate)).pending).toEqual([]);
    });

    test('tells the creator, naming the group and the invitation', async () => {
        const outcome = await declineInvite(answer());

        expect(outcome).toBe('told');
        expect(transport.sent).toEqual([{ recipientId: CREATOR, control: { type: 'decline', groupId, inviteId } }]);
    });

    test('makes the creator record the invitation as declined', async () => {
        await declineInvite(answer());

        await creatorReceives(transport.sent[0].control!);

        expect((await loadInviteState(creatorGate)).sent[0].status).toBe('declined');
    });

    test('still declines, and says the creator was not told, when the answer cannot be sent', async () => {
        transport.sendEnvelope.mockRejectedValueOnce(new Error('relay refused'));

        const outcome = await declineInvite(answer());

        expect(outcome).toBe('not-told');
        expect((await loadInviteState(gate)).pending).toEqual([]);
    });

    test('refuses an invitation this client is not holding, sending nothing', async () => {
        await expect(declineInvite({ ...answer(), groupId: 'ef'.repeat(16) })).rejects.toThrow('unknown invitation');

        expect(transport.sent).toEqual([]);
    });

    test('does not show the same invitation again when it is delivered a second time', async () => {
        await declineInvite(answer());
        const replay: GroupControl = {
            type: 'invite',
            groupId,
            salt: (await loadGroupOrigin(creatorGate, groupId))!.salt,
            inviteId,
            revision: 1,
            name: 'Book club',
            members: [CREATOR, OTHER, SELF],
        };

        const isChanged = await receiveGroupControl({
            gate,
            selfRecipientId: SELF,
            control: replay,
            senderKey: CREATOR_KEY,
            now: NOW,
        });

        expect(isChanged).toBe(false);
    });
});
