import { describe, expect, test, vi } from 'vitest';
import { IDBFactory } from 'fake-indexeddb';

/**
 * The core is replaced by stand-ins at its boundary. A bundle is its owner's
 * identity key; "sealing" keeps the plaintext readable so a test can decode
 * what was sent. The group ID derivation mixes the creator's key with the
 * salt, so an ID matches only the key and salt it was made from.
 */
const core = vi.hoisted(() => ({
    derive_group_id: vi.fn((creatorKey: Uint8Array, salt: Uint8Array) => {
        if (creatorKey.length !== 33 || salt.length !== 16) throw new Error('BadInput');
        return Uint8Array.from(salt, (byte, i) => byte ^ creatorKey[i + 1]);
    }),
    bundle_identity_key_bytes: vi.fn((bundle: Uint8Array) => bundle.slice()),
    establish_session_from_bundle: vi.fn(() => ({})),
    encrypt_message_sealed: vi.fn((_session: unknown, plaintext: Uint8Array) => plaintext.slice()),
}));

vi.mock('../../../core/bindings/wasm/pkg/index.js', () => ({
    derive_group_id: core.derive_group_id,
    bundle_identity_key_bytes: core.bundle_identity_key_bytes,
    establish_session_from_bundle: core.establish_session_from_bundle,
    encrypt_message_sealed: core.encrypt_message_sealed,
    IdentityHandle: class {},
}));

import { decodeGroupControl, type GroupControl } from './group_control';
import { inviteToGroup } from './group_invite_send';
import { inviteFromControl, loadInviteState } from './group_invites';
import { loadGroupOrigin, newGroupOrigin, saveGroupOrigin } from './group_origin';
import { addGroup } from './group_store';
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
const INVITEE = idOf(key(0x42));
const OTHER = idOf(key(0x63));
const identity = {} as never;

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
        lookupPrekey: vi.fn(async (recipientId: string) => Uint8Array.from(atob(recipientId), (c) => c.charCodeAt(0))),
        sendEnvelope: vi.fn(async (recipientId: string, envelope: Uint8Array) => {
            sent.push({ recipientId, control: decodeGroupControl(envelope) });
        }),
    };
}

/** A gate holding a group named "Book club" that CREATOR made. */
async function gateWithCreatedGroup() {
    const gate = await openGate();
    const { groupId, origin } = newGroupOrigin(CREATOR);
    await saveGroupOrigin(gate, groupId, origin);
    await addGroup(gate, 'Book club', groupId);
    return { gate, groupId };
}

const invite = (gate: StorageGate, groupId: string, transport: ReturnType<typeof makeTransport>, to = INVITEE, members = [CREATOR, INVITEE]) =>
    inviteToGroup({ gate, identity, selfRecipientId: CREATOR, groupId, members, recipientId: to, transport });

describe('inviteToGroup', () => {
    test('should_send_the_invited_person_an_invitation_they_believe', async () => {
        const { gate, groupId } = await gateWithCreatedGroup();
        const transport = makeTransport();

        const result = await invite(gate, groupId, transport);

        expect(result).toBe('sent');
        expect(transport.sent).toHaveLength(1);
        expect(transport.sent[0].recipientId).toBe(INVITEE);
        expect(inviteFromControl(transport.sent[0].control!, CREATOR_KEY, INVITEE, 5)).toMatchObject({
            groupId,
            name: 'Book club',
            members: [CREATOR, INVITEE],
            creatorId: CREATOR,
            revision: 1,
        });
    });

    test('should_store_the_new_revision', async () => {
        const { gate, groupId } = await gateWithCreatedGroup();

        await invite(gate, groupId, makeTransport());

        expect((await loadGroupOrigin(gate, groupId))!.revision).toBe(1);
    });

    test('should_record_the_invitation_as_unanswered', async () => {
        const { gate, groupId } = await gateWithCreatedGroup();
        const transport = makeTransport();

        await invite(gate, groupId, transport);

        const control = transport.sent[0].control as Extract<GroupControl, { type: 'invite' }>;
        expect((await loadInviteState(gate)).sent).toEqual([
            { groupId, recipientId: INVITEE, inviteId: control.inviteId, status: 'invited' },
        ]);
    });

    test('should_give_a_second_invitation_the_next_revision', async () => {
        const { gate, groupId } = await gateWithCreatedGroup();
        const transport = makeTransport();
        await invite(gate, groupId, transport);

        await invite(gate, groupId, transport, OTHER, [CREATOR, INVITEE, OTHER]);

        expect(transport.sent[1].control).toMatchObject({ revision: 2, members: [CREATOR, INVITEE, OTHER] });
    });

    test('should_have_stored_the_revision_and_the_invitation_before_sending', async () => {
        const { gate, groupId } = await gateWithCreatedGroup();
        const transport = makeTransport();
        const storedAtSend: unknown[] = [];
        transport.sendEnvelope.mockImplementationOnce(async () => {
            storedAtSend.push((await loadGroupOrigin(gate, groupId))!.revision, (await loadInviteState(gate)).sent.length);
        });

        await invite(gate, groupId, transport);

        expect(storedAtSend).toEqual([1, 1]);
    });

    test('should_reject_and_keep_the_used_revision_when_the_relay_refuses', async () => {
        const { gate, groupId } = await gateWithCreatedGroup();
        const transport = makeTransport();
        transport.sendEnvelope.mockRejectedValueOnce(new Error('relay refused'));

        await expect(invite(gate, groupId, transport)).rejects.toThrow('relay refused');

        expect((await loadGroupOrigin(gate, groupId))!.revision).toBe(1);
    });

    test('should_send_nothing_for_a_group_with_no_stored_origin', async () => {
        const gate = await openGate();
        const { group } = await addGroup(gate, 'Old group');
        const transport = makeTransport();

        const result = await invite(gate, group.id, transport);

        expect(result).toBe('not-creator');
        expect(transport.lookupPrekey).not.toHaveBeenCalled();
        expect((await loadInviteState(gate)).sent).toEqual([]);
    });

    test('should_send_nothing_for_a_group_someone_else_created', async () => {
        const { gate, groupId } = await gateWithCreatedGroup();
        const transport = makeTransport();

        const result = await inviteToGroup({
            gate,
            identity,
            selfRecipientId: INVITEE,
            groupId,
            members: [CREATOR, INVITEE, OTHER],
            recipientId: OTHER,
            transport,
        });

        expect(result).toBe('not-creator');
        expect(transport.sent).toEqual([]);
        expect((await loadGroupOrigin(gate, groupId))!.revision).toBe(0);
    });

    test('should_reject_a_group_that_is_not_listed', async () => {
        const gate = await openGate();
        const { groupId, origin } = newGroupOrigin(CREATOR);
        await saveGroupOrigin(gate, groupId, origin);

        await expect(invite(gate, groupId, makeTransport())).rejects.toThrow('unknown group');
    });

    test('should_reject_and_store_nothing_when_the_member_list_omits_the_invited_person', async () => {
        const { gate, groupId } = await gateWithCreatedGroup();
        const transport = makeTransport();

        await expect(invite(gate, groupId, transport, INVITEE, [CREATOR, OTHER])).rejects.toThrow(
            'the member list must name the creator and the invited person',
        );

        expect((await loadGroupOrigin(gate, groupId))!.revision).toBe(0);
        expect(transport.sent).toEqual([]);
    });

    test('should_keep_one_invitation_per_person_when_inviting_again', async () => {
        const { gate, groupId } = await gateWithCreatedGroup();
        const transport = makeTransport();
        await invite(gate, groupId, transport);

        await invite(gate, groupId, transport);

        const second = transport.sent[1].control as Extract<GroupControl, { type: 'invite' }>;
        expect((await loadInviteState(gate)).sent).toEqual([
            { groupId, recipientId: INVITEE, inviteId: second.inviteId, status: 'invited' },
        ]);
    });
});
