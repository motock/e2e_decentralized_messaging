import { describe, expect, test, vi } from 'vitest';

/**
 * The core's group ID derivation is replaced by a stand-in that mixes the
 * creator's key with the salt, so an ID matches only the key and salt it was
 * made from. The real derivation is tested in core/protocol/src/group_id.rs.
 */
const core = vi.hoisted(() => ({
    derive_group_id: vi.fn((creatorKey: Uint8Array, salt: Uint8Array) => {
        if (creatorKey.length !== 33 || salt.length !== 16) throw new Error('BadInput');
        return Uint8Array.from(salt, (byte, i) => byte ^ creatorKey[i + 1]);
    }),
}));

vi.mock('../../../core/bindings/wasm/pkg/index.js', () => ({
    derive_group_id: core.derive_group_id,
}));

import { decodeGroupControl, encodeGroupControl, MAX_INVITED_MEMBERS } from './group_control';
import { inviteFromControl } from './group_invites';
import {
    groupOriginRecordId,
    loadGroupOrigin,
    newGroupOrigin,
    nextInvite,
    saveGroupOrigin,
    validatedGroupOrigin,
    type GroupOrigin,
} from './group_origin';
import { MAX_GROUP_REVISION } from './group_wire';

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
const OTHER_GROUP_ID = 'ffeeddccbbaa99887766554433221100';

function makeGate() {
    const records = new Map<string, unknown>();
    return {
        records,
        get: vi.fn(async (store: string, id: string) => records.get(`${store}/${id}`) ?? null),
        put: vi.fn(async (store: string, id: string, value: unknown) => {
            records.set(`${store}/${id}`, value);
        }),
    };
}

/** A group the creator just made, with its origin. */
const created = () => newGroupOrigin(CREATOR);

describe('newGroupOrigin', () => {
    test('should_give_an_id_the_creator_and_salt_derive', () => {
        const { groupId, origin } = created();

        expect(validatedGroupOrigin(origin, groupId)).toEqual(origin);
    });

    test('should_start_the_member_list_at_revision_zero', () => {
        expect(created().origin.revision).toBe(0);
    });

    test('should_give_a_different_group_each_time', () => {
        expect(created().groupId).not.toBe(created().groupId);
    });

    test('should_refuse_a_creator_that_is_not_a_recipient_id', () => {
        expect(() => newGroupOrigin('alice')).toThrow('not a recipient ID');
    });
});

describe('validatedGroupOrigin', () => {
    test('should_give_null_for_nothing_stored', () => {
        expect(validatedGroupOrigin(null, created().groupId)).toBeNull();
    });

    test('should_refuse_an_origin_stored_under_another_group', () => {
        expect(validatedGroupOrigin(created().origin, OTHER_GROUP_ID)).toBeNull();
    });

    test('should_refuse_an_origin_naming_another_creator', () => {
        const { groupId, origin } = created();

        expect(validatedGroupOrigin({ ...origin, creatorId: OTHER }, groupId)).toBeNull();
    });

    test('should_refuse_an_origin_with_another_salt', () => {
        const { groupId, origin } = created();

        expect(validatedGroupOrigin({ ...origin, salt: '0'.repeat(32) }, groupId)).toBeNull();
    });

    test('should_refuse_an_unknown_version', () => {
        const { groupId, origin } = created();

        expect(validatedGroupOrigin({ ...origin, version: 2 }, groupId)).toBeNull();
    });

    test('should_refuse_a_negative_revision', () => {
        const { groupId, origin } = created();

        expect(validatedGroupOrigin({ ...origin, revision: -1 }, groupId)).toBeNull();
    });

    test('should_refuse_a_revision_that_is_not_a_number', () => {
        const { groupId, origin } = created();

        expect(validatedGroupOrigin({ ...origin, revision: '1' }, groupId)).toBeNull();
    });

    test('should_accept_the_largest_revision', () => {
        const { groupId, origin } = created();
        const stored = { ...origin, revision: MAX_GROUP_REVISION };

        expect(validatedGroupOrigin(stored, groupId)).toEqual(stored);
    });
});

describe('loadGroupOrigin and saveGroupOrigin', () => {
    test('should_load_what_was_saved', async () => {
        const gate = makeGate();
        const { groupId, origin } = created();

        await saveGroupOrigin(gate as never, groupId, origin);

        expect(await loadGroupOrigin(gate as never, groupId)).toEqual(origin);
    });

    test('should_load_null_when_nothing_was_saved', async () => {
        expect(await loadGroupOrigin(makeGate() as never, created().groupId)).toBeNull();
    });

    test('should_refuse_to_save_an_origin_under_another_group', async () => {
        const gate = makeGate();

        await expect(saveGroupOrigin(gate as never, OTHER_GROUP_ID, created().origin)).rejects.toThrow(
            'the origin does not belong to this group',
        );
        expect(gate.put).not.toHaveBeenCalled();
    });

    test('should_load_null_for_a_stored_record_that_was_changed', async () => {
        const gate = makeGate();
        const { groupId, origin } = created();
        gate.records.set(`session/${groupOriginRecordId(groupId)}`, { ...origin, creatorId: OTHER });

        expect(await loadGroupOrigin(gate as never, groupId)).toBeNull();
    });

    test('should_refuse_a_malformed_group_id', async () => {
        await expect(loadGroupOrigin(makeGate() as never, 'group-origin')).rejects.toThrow('unknown group');
    });
});

describe('nextInvite', () => {
    const invite = (origin: GroupOrigin, groupId: string, members = [CREATOR, INVITEE], to = INVITEE) =>
        nextInvite(origin, groupId, CREATOR, 'Book club', members, to);

    test('should_write_an_invitation_the_invited_person_believes', () => {
        const { groupId, origin } = created();

        const { control } = invite(origin, groupId);

        expect(inviteFromControl(control, CREATOR_KEY, INVITEE, 5)).toMatchObject({
            groupId,
            name: 'Book club',
            members: [CREATOR, INVITEE],
            creatorId: CREATOR,
            revision: 1,
        });
    });

    test('should_write_an_invitation_that_survives_encoding', () => {
        const { groupId, origin } = created();

        const { control } = invite(origin, groupId);

        expect(decodeGroupControl(encodeGroupControl(control))).toEqual(control);
    });

    test('should_move_the_origin_to_the_revision_the_invitation_carries', () => {
        const { groupId, origin } = created();

        const next = invite(origin, groupId);

        expect(next.origin).toEqual({ ...origin, revision: 1 });
        expect(next.control.revision).toBe(1);
    });

    test('should_give_each_invitation_a_later_revision', () => {
        const { groupId, origin } = created();
        const first = invite(origin, groupId);

        const second = invite(first.origin, groupId, [CREATOR, INVITEE, OTHER], OTHER);

        expect(second.control.revision).toBe(2);
    });

    test('should_give_each_invitation_its_own_invite_id', () => {
        const { groupId, origin } = created();

        expect(invite(origin, groupId).control.inviteId).not.toBe(invite(origin, groupId).control.inviteId);
    });

    test('should_not_change_the_origin_it_was_given', () => {
        const { groupId, origin } = created();
        const before = { ...origin };

        invite(origin, groupId);

        expect(origin).toEqual(before);
    });

    test('should_refuse_when_this_client_did_not_create_the_group', () => {
        const { groupId, origin } = created();

        expect(() => nextInvite(origin, groupId, INVITEE, 'Book club', [CREATOR, INVITEE, OTHER], OTHER)).toThrow(
            'only the creator of a group can invite to it',
        );
    });

    test('should_refuse_an_origin_that_belongs_to_another_group', () => {
        expect(() => invite(created().origin, OTHER_GROUP_ID)).toThrow('the origin does not belong to this group');
    });

    test('should_refuse_to_invite_the_creator', () => {
        const { groupId, origin } = created();

        expect(() => invite(origin, groupId, [CREATOR, INVITEE], CREATOR)).toThrow('the creator is already in the group');
    });

    test('should_refuse_a_member_list_without_the_invited_person', () => {
        const { groupId, origin } = created();

        expect(() => invite(origin, groupId, [CREATOR, OTHER])).toThrow(
            'the member list must name the creator and the invited person',
        );
    });

    test('should_refuse_a_member_list_without_the_creator', () => {
        const { groupId, origin } = created();

        expect(() => invite(origin, groupId, [INVITEE, OTHER])).toThrow(
            'the member list must name the creator and the invited person',
        );
    });

    test('should_accept_the_largest_member_list', () => {
        const { groupId, origin } = created();
        const members = [CREATOR, INVITEE, ...Array.from({ length: MAX_INVITED_MEMBERS - 2 }, (_, i) => idOf(key(0x80 + i)))];

        expect(invite(origin, groupId, members).control.members).toHaveLength(MAX_INVITED_MEMBERS);
    });

    test('should_refuse_a_member_list_one_over_the_largest', () => {
        const { groupId, origin } = created();
        const members = [CREATOR, INVITEE, ...Array.from({ length: MAX_INVITED_MEMBERS - 1 }, (_, i) => idOf(key(0x80 + i)))];

        expect(() => invite(origin, groupId, members)).toThrow('too many members');
    });

    test('should_refuse_when_the_revision_cannot_go_higher', () => {
        const { groupId, origin } = created();

        expect(() => invite({ ...origin, revision: MAX_GROUP_REVISION }, groupId)).toThrow(
            'the group has changed too many times',
        );
    });
});
