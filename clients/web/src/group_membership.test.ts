/**
 * The creator's member list: which received lists are believed and stored,
 * and what the creator sends. Real store code and real invitation code over
 * an in-memory stand-in for StorageGate. The core is replaced at its
 * boundary: a bundle is its owner's identity key, "sealing" keeps the
 * plaintext readable, and the group ID derivation mixes the creator's key
 * with the salt.
 */

import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../../../core/bindings/wasm/pkg/index.js', () => ({
    derive_group_id: (creatorKey: Uint8Array, salt: Uint8Array) =>
        Uint8Array.from(salt, (byte, i) => byte ^ creatorKey[i + 1]),
    bundle_identity_key_bytes: (bundle: Uint8Array) => bundle.slice(),
    establish_session_from_bundle: () => ({}),
    encrypt_message_sealed: (_session: unknown, plaintext: Uint8Array) => plaintext.slice(),
    IdentityHandle: class {},
}));

import { decodeGroupControl, type GroupControl } from './group_control';
import { receiveGroupControl } from './group_control_inbox';
import { loadInviteState } from './group_invites';
import { acceptMembers, loadPublishedMembers, publishMembers, validatedPublishedMembers } from './group_membership';
import { loadGroupOrigin, saveGroupOrigin } from './group_origin';

/** A 33-byte identity key: the type byte, then `fill` 32 times. */
function key(fill: number): Uint8Array {
    const bytes = new Uint8Array(33).fill(fill);
    bytes[0] = 0x05;
    return bytes;
}

const idOf = (bytes: Uint8Array) => btoa(String.fromCharCode(...bytes));
const keyOf = (recipientId: string) => Uint8Array.from(atob(recipientId), (char) => char.charCodeAt(0));
const hex = (bytes: Uint8Array) => Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join('');

const SELF = idOf(key(0x11));
const CREATOR_KEY = key(0x41);
const CREATOR = idOf(CREATOR_KEY);
const BOB_KEY = key(0x52);
const BOB = idOf(BOB_KEY);
const CAROL = idOf(key(0x63));
const SALT = '0f'.repeat(16);
/** The ID the stand-in derivation gives a group made with SALT by the holder of `fill`. */
const groupIdOf = (fill: number) => hex(Uint8Array.from({ length: 16 }, () => 0x0f ^ fill));
const GROUP_ID = groupIdOf(0x41);
const OWN_GROUP_ID = groupIdOf(0x11);
const NOW = 1_700_000_000_000;

type Members = Extract<GroupControl, { type: 'members' }>;

const membersControl = (overrides: Partial<Members> = {}): Members => ({
    type: 'members',
    groupId: GROUP_ID,
    revision: 2,
    members: [CREATOR, SELF, CAROL],
    ...overrides,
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

type Gate = ReturnType<typeof makeGate>;

/** A gate holding CREATOR's group, joined at `revision`. */
async function gateInGroup(revision = 1) {
    const gate = makeGate();
    await saveGroupOrigin(gate as never, GROUP_ID, { version: 1, creatorId: CREATOR, salt: SALT, revision });
    return gate;
}

/** A gate holding an unanswered invitation from CREATOR at revision 1. */
async function gateWithPendingInvite() {
    const gate = makeGate();
    await receiveGroupControl({
        gate: gate as never,
        selfRecipientId: SELF,
        control: {
            type: 'invite',
            groupId: GROUP_ID,
            salt: SALT,
            inviteId: 'ab'.repeat(16),
            revision: 1,
            name: 'Book club',
            members: [CREATOR, SELF],
        },
        senderKey: CREATOR_KEY,
        now: NOW,
    });
    return gate;
}

const accept = (gate: Gate, control: Members, senderKey = CREATOR_KEY) =>
    acceptMembers({ gate: gate as never, selfRecipientId: SELF, control, senderKey });

const storedList = (gate: Gate) => loadPublishedMembers(gate as never, GROUP_ID);
const storedRevision = async (gate: Gate, groupId = GROUP_ID) => (await loadGroupOrigin(gate as never, groupId))?.revision;

/** The connection lists go out on; records what it is sent. */
function makeTransport() {
    const sent: { recipientId: string; control: GroupControl | null }[] = [];
    return {
        sent,
        lookupPrekey: vi.fn(async (recipientId: string) => keyOf(recipientId)),
        sendEnvelope: vi.fn(async (recipientId: string, envelope: Uint8Array) => {
            sent.push({ recipientId, control: decodeGroupControl(envelope) });
        }),
    };
}

/** A gate holding a group SELF created, at `revision`. */
async function gateWithOwnGroup(revision = 1) {
    const gate = makeGate();
    await saveGroupOrigin(gate as never, OWN_GROUP_ID, { version: 1, creatorId: SELF, salt: SALT, revision });
    return gate;
}

const publish = (gate: Gate, transport: ReturnType<typeof makeTransport>, overrides: Record<string, unknown> = {}) =>
    publishMembers({
        gate: gate as never,
        identity: {} as never,
        selfRecipientId: SELF,
        groupId: OWN_GROUP_ID,
        members: [SELF, BOB, CAROL],
        recipients: [BOB],
        isNewRevision: false,
        transport,
        ...overrides,
    });

let gate: Gate;

beforeEach(() => {
    gate = makeGate();
});

describe('a member list received for a group this client is in', () => {
    it('stores a newer list from the creator', async () => {
        gate = await gateInGroup(1);

        const isChanged = await accept(gate, membersControl());

        expect(isChanged).toBe(true);
        expect(await storedList(gate)).toEqual({ version: 1, revision: 2, members: [CREATOR, SELF, CAROL] });
    });

    it('moves the group to the revision of the list', async () => {
        gate = await gateInGroup(1);

        await accept(gate, membersControl({ revision: 5 }));

        expect(await storedRevision(gate)).toBe(5);
    });

    it('ignores a list at the revision already held', async () => {
        gate = await gateInGroup(2);

        const isChanged = await accept(gate, membersControl({ revision: 2 }));

        expect(isChanged).toBe(false);
        expect(await storedList(gate)).toBeNull();
    });

    it('ignores an older list, so a removed person cannot be replayed back in', async () => {
        gate = await gateInGroup(1);
        await accept(gate, membersControl({ revision: 3, members: [CREATOR, SELF] }));

        const isChanged = await accept(gate, membersControl({ revision: 2, members: [CREATOR, SELF, CAROL] }));

        expect(isChanged).toBe(false);
        expect(await storedList(gate)).toEqual({ version: 1, revision: 3, members: [CREATOR, SELF] });
    });

    it('ignores a list sent by a member who is not the creator', async () => {
        gate = await gateInGroup(1);

        const isChanged = await accept(gate, membersControl({ members: [CREATOR, SELF, BOB] }), BOB_KEY);

        expect(isChanged).toBe(false);
        expect(await storedList(gate)).toBeNull();
        expect(await storedRevision(gate)).toBe(1);
    });

    it('ignores a list that does not name the creator', async () => {
        gate = await gateInGroup(1);

        const isChanged = await accept(gate, membersControl({ members: [SELF, CAROL] }));

        expect(isChanged).toBe(false);
        expect(await storedList(gate)).toBeNull();
    });

    it('stores a list that no longer names this client', async () => {
        gate = await gateInGroup(1);

        const isChanged = await accept(gate, membersControl({ members: [CREATOR, CAROL] }));

        expect(isChanged).toBe(true);
        expect((await storedList(gate))?.members).toEqual([CREATOR, CAROL]);
    });

    it('ignores a list this client appears to have sent itself', async () => {
        gate = await gateWithOwnGroup(1);

        const isChanged = await acceptMembers({
            gate: gate as never,
            selfRecipientId: SELF,
            control: membersControl({ groupId: OWN_GROUP_ID, members: [SELF, BOB] }),
            senderKey: keyOf(SELF),
        });

        expect(isChanged).toBe(false);
        expect(await storedRevision(gate, OWN_GROUP_ID)).toBe(1);
    });

    it('leaves the revision where it was when the list cannot be stored', async () => {
        gate = await gateInGroup(1);
        const put = gate.put.getMockImplementation()!;
        gate.put.mockImplementation(async (store: string, id: string, value: unknown) => {
            if (id.startsWith('group-members:')) throw new Error('quota');
            await put(store, id, value);
        });

        await expect(accept(gate, membersControl())).rejects.toThrow('quota');

        expect(await storedRevision(gate)).toBe(1);
    });

    it('is reached through the control inbox', async () => {
        gate = await gateInGroup(1);

        const isChanged = await receiveGroupControl({
            gate: gate as never,
            selfRecipientId: SELF,
            control: membersControl(),
            senderKey: CREATOR_KEY,
            now: NOW,
        });

        expect(isChanged).toBe(true);
        expect((await storedList(gate))?.revision).toBe(2);
    });
});

describe('a member list received for a group this client holds no part of', () => {
    it('ignores a list for an unknown group', async () => {
        const isChanged = await accept(gate, membersControl());

        expect(isChanged).toBe(false);
        expect(gate.records.size).toBe(0);
    });

    it('gives a waiting invitation the newer list', async () => {
        gate = await gateWithPendingInvite();

        const isChanged = await accept(gate, membersControl());

        expect(isChanged).toBe(true);
        expect((await loadInviteState(gate as never)).pending).toMatchObject([
            { groupId: GROUP_ID, revision: 2, members: [CREATOR, SELF, CAROL], name: 'Book club' },
        ]);
    });

    it('drops a waiting invitation when the newer list no longer names this client', async () => {
        gate = await gateWithPendingInvite();

        const isChanged = await accept(gate, membersControl({ members: [CREATOR, CAROL] }));

        expect(isChanged).toBe(true);
        expect((await loadInviteState(gate as never)).pending).toEqual([]);
    });

    it('leaves a waiting invitation alone for a list that is not newer', async () => {
        gate = await gateWithPendingInvite();

        const isChanged = await accept(gate, membersControl({ revision: 1 }));

        expect(isChanged).toBe(false);
        expect((await loadInviteState(gate as never)).pending[0].members).toEqual([CREATOR, SELF]);
    });

    it('leaves a waiting invitation alone for a list from someone else', async () => {
        gate = await gateWithPendingInvite();

        const isChanged = await accept(gate, membersControl({ members: [CREATOR, SELF, BOB] }), BOB_KEY);

        expect(isChanged).toBe(false);
        expect((await loadInviteState(gate as never)).pending[0].revision).toBe(1);
    });
});

describe('a stored member list', () => {
    it('reads back as null when the record is damaged', () => {
        expect(validatedPublishedMembers({ version: 1, revision: 2, members: [CREATOR, 'not a key'] })).toBeNull();
    });

    it('reads back as null when a member is named twice', () => {
        expect(validatedPublishedMembers({ version: 1, revision: 2, members: [CREATOR, CREATOR] })).toBeNull();
    });

    it('reads back as null at revision zero', () => {
        expect(validatedPublishedMembers({ version: 1, revision: 0, members: [CREATOR] })).toBeNull();
    });

    it('reads back as null when nothing is stored', () => {
        expect(validatedPublishedMembers(null)).toBeNull();
    });
});

describe('sending the member list', () => {
    it('sends the whole list at the current revision to each recipient', async () => {
        gate = await gateWithOwnGroup(3);
        const transport = makeTransport();

        const notTold = await publish(gate, transport, { recipients: [BOB, CAROL] });

        const control = { type: 'members', groupId: OWN_GROUP_ID, revision: 3, members: [SELF, BOB, CAROL] };
        expect(notTold).toEqual([]);
        expect(transport.sent).toEqual([
            { recipientId: BOB, control },
            { recipientId: CAROL, control },
        ]);
    });

    it('keeps the revision when the change already has one', async () => {
        gate = await gateWithOwnGroup(3);

        await publish(gate, makeTransport());

        expect(await storedRevision(gate, OWN_GROUP_ID)).toBe(3);
    });

    it('stores the next revision before sending when asked for a new one', async () => {
        gate = await gateWithOwnGroup(3);
        const transport = makeTransport();
        let revisionWhenSent: number | undefined;
        transport.sendEnvelope.mockImplementationOnce(async () => {
            revisionWhenSent = await storedRevision(gate, OWN_GROUP_ID);
        });

        await publish(gate, transport, { isNewRevision: true, members: [SELF, BOB] });

        expect(revisionWhenSent).toBe(4);
    });

    it('sends the new revision number when asked for a new one', async () => {
        gate = await gateWithOwnGroup(3);
        const transport = makeTransport();

        await publish(gate, transport, { isNewRevision: true, members: [SELF, BOB] });

        expect(transport.sent[0].control).toMatchObject({ revision: 4, members: [SELF, BOB] });
    });

    it('never sends the list to this client itself', async () => {
        gate = await gateWithOwnGroup(3);
        const transport = makeTransport();

        await publish(gate, transport, { recipients: [SELF, BOB] });

        expect(transport.sent.map((sent) => sent.recipientId)).toEqual([BOB]);
    });

    it('reports who could not be told and still tells the others', async () => {
        gate = await gateWithOwnGroup(3);
        const transport = makeTransport();
        transport.sendEnvelope.mockRejectedValueOnce(new Error('relay refused'));

        const notTold = await publish(gate, transport, { recipients: [BOB, CAROL] });

        expect(notTold).toEqual([BOB]);
        expect(transport.sent.map((sent) => sent.recipientId)).toEqual([CAROL]);
    });

    it('sends nothing for a group someone else created', async () => {
        gate = await gateInGroup(1);
        const transport = makeTransport();

        const result = await publish(gate, transport, { groupId: GROUP_ID, members: [CREATOR, SELF, BOB] });

        expect(result).toBe('not-creator');
        expect(transport.sent).toEqual([]);
    });

    it('sends nothing for a group with no stored origin', async () => {
        const transport = makeTransport();

        const result = await publish(gate, transport);

        expect(result).toBe('not-creator');
        expect(transport.sent).toEqual([]);
    });

    it('refuses a list that does not name the creator', async () => {
        gate = await gateWithOwnGroup(3);
        const transport = makeTransport();

        await expect(publish(gate, transport, { members: [BOB, CAROL] })).rejects.toThrow(
            'the member list must name the creator',
        );
        expect(transport.sent).toEqual([]);
    });

    it('refuses to send before the group has a first revision', async () => {
        gate = await gateWithOwnGroup(0);
        const transport = makeTransport();

        await expect(publish(gate, transport)).rejects.toThrow('the group has no member list to send yet');
        expect(transport.sent).toEqual([]);
    });

    it('refuses a new revision past the highest one', async () => {
        gate = await gateWithOwnGroup(0xffffffff);
        const transport = makeTransport();

        await expect(publish(gate, transport, { isNewRevision: true })).rejects.toThrow(
            'the group has changed too many times',
        );
        expect(transport.sent).toEqual([]);
    });
});
