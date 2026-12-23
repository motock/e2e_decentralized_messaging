import { beforeEach, describe, expect, test, vi } from 'vitest';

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

import type { GroupControl } from './group_control';
import {
    MAX_ANSWERED_INVITES,
    MAX_PENDING_INVITES,
    MAX_SENT_INVITES,
    creatorGroupId,
    inviteFromControl,
    loadInviteState,
    saveInviteState,
    validatedInviteState,
    withAnswer,
    withAnsweredInvite,
    withReceivedInvite,
    withSentInvite,
    type InviteState,
    type PendingInvite,
} from './group_invites';

/** A 33-byte identity key: the type byte, then `fill` 32 times. */
function key(fill: number): Uint8Array {
    const bytes = new Uint8Array(33).fill(fill);
    bytes[0] = 0x05;
    return bytes;
}

const idOf = (bytes: Uint8Array) => btoa(String.fromCharCode(...bytes));
const hex = (bytes: Uint8Array) => Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join('');

const CREATOR_KEY = key(0x21);
const CREATOR = idOf(CREATOR_KEY);
const SELF = idOf(key(0x42));
const OTHER = idOf(key(0x63));
const SALT = '000102030405060708090a0b0c0d0e0f';
const SALT_BYTES = Uint8Array.from({ length: 16 }, (_, i) => i);
const GROUP_ID = hex(core.derive_group_id(CREATOR_KEY, SALT_BYTES));
const INVITE_ID = 'a0a1a2a3a4a5a6a7a8a9aaabacadaeaf';
const OTHER_INVITE_ID = 'b0b1b2b3b4b5b6b7b8b9babbbcbdbebf';
const OTHER_GROUP_ID = 'ffeeddccbbaa99887766554433221100';
const NOW = 1_700_000_000_000;

function inviteControl(change: Partial<Extract<GroupControl, { type: 'invite' }>> = {}): GroupControl {
    return {
        type: 'invite',
        groupId: GROUP_ID,
        salt: SALT,
        inviteId: INVITE_ID,
        revision: 1,
        name: 'Book club',
        members: [CREATOR, SELF, OTHER],
        ...change,
    };
}

function pendingInvite(change: Partial<PendingInvite> = {}): PendingInvite {
    return {
        groupId: GROUP_ID,
        salt: SALT,
        inviteId: INVITE_ID,
        revision: 1,
        name: 'Book club',
        members: [CREATOR, SELF, OTHER],
        creatorId: CREATOR,
        receivedAt: NOW,
        ...change,
    };
}

const emptyState = (): InviteState => ({ version: 1, pending: [], answered: [], sent: [] });

function makeGate(initial: unknown = null) {
    const records = new Map<string, unknown>();
    if (initial !== null) records.set('session/group-invites', initial);
    return {
        records,
        get: vi.fn(async (store: string, id: string) => records.get(`${store}/${id}`) ?? null),
        put: vi.fn(async (store: string, id: string, value: unknown) => {
            records.set(`${store}/${id}`, value);
        }),
    };
}

beforeEach(() => {
    core.derive_group_id.mockClear();
});

describe('creatorGroupId', () => {
    test('should_give_the_id_the_core_derives_from_the_key_and_salt', () => {
        expect(creatorGroupId(CREATOR_KEY, SALT)).toBe(GROUP_ID);
    });

    test('should_give_null_when_the_core_refuses_the_key', () => {
        expect(creatorGroupId(new Uint8Array(5), SALT)).toBeNull();
    });

    test('should_give_null_for_a_salt_that_is_not_32_hex_characters', () => {
        expect(creatorGroupId(CREATOR_KEY, 'zz')).toBeNull();
    });
});

describe('inviteFromControl', () => {
    test('should_accept_an_invitation_from_the_creator_that_names_this_client', () => {
        expect(inviteFromControl(inviteControl(), CREATOR_KEY, SELF, NOW)).toEqual(pendingInvite());
    });

    test('should_refuse_an_invitation_whose_group_id_the_sender_could_not_have_created', () => {
        expect(inviteFromControl(inviteControl(), key(0x63), SELF, NOW)).toBeNull();
    });

    test('should_refuse_an_invitation_whose_group_id_does_not_match_its_salt', () => {
        expect(inviteFromControl(inviteControl({ groupId: OTHER_GROUP_ID }), CREATOR_KEY, SELF, NOW)).toBeNull();
    });

    test('should_refuse_an_invitation_that_does_not_name_this_client', () => {
        expect(inviteFromControl(inviteControl({ members: [CREATOR, OTHER] }), CREATOR_KEY, SELF, NOW)).toBeNull();
    });

    test('should_refuse_an_invitation_that_does_not_name_its_sender', () => {
        expect(inviteFromControl(inviteControl({ members: [SELF, OTHER] }), CREATOR_KEY, SELF, NOW)).toBeNull();
    });

    test('should_refuse_an_invitation_this_client_sent_to_itself', () => {
        expect(inviteFromControl(inviteControl({ members: [CREATOR, OTHER] }), CREATOR_KEY, CREATOR, NOW)).toBeNull();
    });

    test('should_refuse_a_control_message_that_is_not_an_invitation', () => {
        const join: GroupControl = { type: 'join', groupId: GROUP_ID, inviteId: INVITE_ID };

        expect(inviteFromControl(join, CREATOR_KEY, SELF, NOW)).toBeNull();
    });
});

describe('withReceivedInvite', () => {
    test('should_add_a_new_invitation_to_the_pending_ones', () => {
        const next = withReceivedInvite(emptyState(), pendingInvite(), []);

        expect(next.pending).toEqual([pendingInvite()]);
    });

    test('should_ignore_an_invitation_to_a_group_this_client_already_holds', () => {
        const state = emptyState();

        expect(withReceivedInvite(state, pendingInvite(), [GROUP_ID])).toBe(state);
    });

    test('should_ignore_an_invitation_that_was_already_answered', () => {
        const state = withAnsweredInvite(withReceivedInvite(emptyState(), pendingInvite(), []), GROUP_ID, INVITE_ID);

        expect(withReceivedInvite(state, pendingInvite(), [])).toBe(state);
    });

    test('should_ignore_a_second_copy_of_a_pending_invitation', () => {
        const state = withReceivedInvite(emptyState(), pendingInvite(), []);

        expect(withReceivedInvite(state, pendingInvite(), [])).toBe(state);
    });

    test('should_replace_a_pending_invitation_with_a_later_revision_for_the_same_group', () => {
        const state = withReceivedInvite(emptyState(), pendingInvite(), []);
        const later = pendingInvite({ inviteId: OTHER_INVITE_ID, revision: 2, members: [CREATOR, SELF] });

        expect(withReceivedInvite(state, later, []).pending).toEqual([later]);
    });

    test('should_ignore_an_earlier_revision_than_the_pending_invitation_for_the_same_group', () => {
        const state = withReceivedInvite(emptyState(), pendingInvite({ revision: 2 }), []);

        expect(withReceivedInvite(state, pendingInvite({ inviteId: OTHER_INVITE_ID, revision: 1 }), [])).toBe(state);
    });

    test('should_ignore_the_same_revision_under_another_invite_id', () => {
        const state = withReceivedInvite(emptyState(), pendingInvite(), []);

        expect(withReceivedInvite(state, pendingInvite({ inviteId: OTHER_INVITE_ID }), [])).toBe(state);
    });

    test('should_ignore_a_new_invitation_when_the_pending_list_is_full', () => {
        const full: InviteState = {
            ...emptyState(),
            pending: Array.from({ length: MAX_PENDING_INVITES }, (_, i) =>
                pendingInvite({ groupId: i.toString(16).padStart(32, '0') }),
            ),
        };

        expect(withReceivedInvite(full, pendingInvite(), [])).toBe(full);
    });
});

describe('withAnsweredInvite', () => {
    test('should_remove_the_invitation_from_the_pending_ones', () => {
        const state = withReceivedInvite(emptyState(), pendingInvite(), []);

        expect(withAnsweredInvite(state, GROUP_ID, INVITE_ID).pending).toEqual([]);
    });

    test('should_remember_the_answered_invitation', () => {
        const state = withReceivedInvite(emptyState(), pendingInvite(), []);

        expect(withAnsweredInvite(state, GROUP_ID, INVITE_ID).answered).toEqual([`${GROUP_ID}:${INVITE_ID}`]);
    });

    test('should_leave_another_pending_invitation_in_place', () => {
        const other = pendingInvite({ groupId: OTHER_GROUP_ID, inviteId: OTHER_INVITE_ID });
        const state = withReceivedInvite(withReceivedInvite(emptyState(), pendingInvite(), []), other, []);

        expect(withAnsweredInvite(state, GROUP_ID, INVITE_ID).pending).toEqual([other]);
    });

    test('should_forget_the_oldest_answer_when_the_list_is_full', () => {
        const full: InviteState = {
            ...emptyState(),
            answered: Array.from({ length: MAX_ANSWERED_INVITES }, (_, i) => `${OTHER_GROUP_ID}:${i.toString(16).padStart(32, '0')}`),
        };

        const next = withAnsweredInvite(full, GROUP_ID, INVITE_ID);

        expect(next.answered).toHaveLength(MAX_ANSWERED_INVITES);
        expect(next.answered.at(-1)).toBe(`${GROUP_ID}:${INVITE_ID}`);
        expect(next.answered).not.toContain(full.answered[0]);
    });
});

describe('withSentInvite and withAnswer', () => {
    const sentState = () => withSentInvite(emptyState(), GROUP_ID, SELF, INVITE_ID);

    test('should_record_a_sent_invitation_as_invited', () => {
        expect(sentState().sent).toEqual([
            { groupId: GROUP_ID, recipientId: SELF, inviteId: INVITE_ID, status: 'invited' },
        ]);
    });

    test('should_replace_an_earlier_invitation_to_the_same_person_and_group', () => {
        const next = withSentInvite(sentState(), GROUP_ID, SELF, OTHER_INVITE_ID);

        expect(next.sent).toEqual([
            { groupId: GROUP_ID, recipientId: SELF, inviteId: OTHER_INVITE_ID, status: 'invited' },
        ]);
    });

    test('should_refuse_a_sent_invitation_when_the_list_is_full', () => {
        const full: InviteState = {
            ...emptyState(),
            sent: Array.from({ length: MAX_SENT_INVITES }, (_, i) => ({
                groupId: i.toString(16).padStart(32, '0'),
                recipientId: SELF,
                inviteId: INVITE_ID,
                status: 'invited' as const,
            })),
        };

        expect(() => withSentInvite(full, GROUP_ID, SELF, INVITE_ID)).toThrow('too many invitations');
    });

    test('should_mark_the_invited_person_joined_when_they_send_join', () => {
        const next = withAnswer(sentState(), { type: 'join', groupId: GROUP_ID, inviteId: INVITE_ID }, SELF);

        expect(next.sent[0].status).toBe('joined');
    });

    test('should_mark_the_invited_person_declined_when_they_send_decline', () => {
        const next = withAnswer(sentState(), { type: 'decline', groupId: GROUP_ID, inviteId: INVITE_ID }, SELF);

        expect(next.sent[0].status).toBe('declined');
    });

    test('should_ignore_an_answer_sent_by_someone_other_than_the_invited_person', () => {
        const state = sentState();

        expect(withAnswer(state, { type: 'join', groupId: GROUP_ID, inviteId: INVITE_ID }, OTHER)).toBe(state);
    });

    test('should_ignore_an_answer_that_names_another_invite_id', () => {
        const state = sentState();

        expect(withAnswer(state, { type: 'join', groupId: GROUP_ID, inviteId: OTHER_INVITE_ID }, SELF)).toBe(state);
    });

    test('should_ignore_an_answer_that_names_another_group', () => {
        const state = sentState();

        expect(withAnswer(state, { type: 'join', groupId: OTHER_GROUP_ID, inviteId: INVITE_ID }, SELF)).toBe(state);
    });

    test('should_ignore_a_second_answer_to_an_invitation_already_answered', () => {
        const joined = withAnswer(sentState(), { type: 'join', groupId: GROUP_ID, inviteId: INVITE_ID }, SELF);

        expect(withAnswer(joined, { type: 'decline', groupId: GROUP_ID, inviteId: INVITE_ID }, SELF)).toBe(joined);
    });

    test('should_ignore_a_control_message_that_is_not_join_or_decline', () => {
        const state = sentState();

        expect(withAnswer(state, { type: 'leave', groupId: GROUP_ID, inviteId: INVITE_ID }, SELF)).toBe(state);
    });
});

describe('validatedInviteState', () => {
    test('should_give_an_empty_state_for_nothing_stored', () => {
        expect(validatedInviteState(null)).toEqual(emptyState());
    });

    test('should_give_an_empty_state_for_another_version', () => {
        expect(validatedInviteState({ version: 2, pending: [pendingInvite()], answered: [], sent: [] })).toEqual(
            emptyState(),
        );
    });

    test('should_keep_a_well_formed_state', () => {
        const state: InviteState = {
            version: 1,
            pending: [pendingInvite()],
            answered: [`${OTHER_GROUP_ID}:${OTHER_INVITE_ID}`],
            sent: [{ groupId: OTHER_GROUP_ID, recipientId: OTHER, inviteId: OTHER_INVITE_ID, status: 'joined' }],
        };

        expect(validatedInviteState(JSON.parse(JSON.stringify(state)))).toEqual(state);
    });

    test.each([
        ['a group id that is not hex', { groupId: 'nope' }],
        ['a name with a forbidden character', { name: 'Book\u202eclub' }],
        ['a name that is not in its stored form', { name: ' Book club ' }],
        ['a member that is not a recipient id', { members: [CREATOR, 'alice'] }],
        ['a creator that is not a member', { creatorId: idOf(key(0x77)) }],
        ['a revision of zero', { revision: 0 }],
        ['a time that is not a number', { receivedAt: 'yesterday' }],
    ])('should_drop_a_pending_invitation_with_%s', (_label, change) => {
        const stored = { version: 1, pending: [{ ...pendingInvite(), ...change }], answered: [], sent: [] };

        expect(validatedInviteState(stored).pending).toEqual([]);
    });

    test('should_drop_an_answered_entry_that_is_not_two_ids', () => {
        const stored = { version: 1, pending: [], answered: ['nope', `${GROUP_ID}:${INVITE_ID}`], sent: [] };

        expect(validatedInviteState(stored).answered).toEqual([`${GROUP_ID}:${INVITE_ID}`]);
    });

    test('should_drop_a_sent_entry_with_an_unknown_status', () => {
        const stored = {
            version: 1,
            pending: [],
            answered: [],
            sent: [{ groupId: GROUP_ID, recipientId: SELF, inviteId: INVITE_ID, status: 'owner' }],
        };

        expect(validatedInviteState(stored).sent).toEqual([]);
    });

    test('should_keep_no_more_pending_invitations_than_the_cap', () => {
        const stored = {
            version: 1,
            pending: Array.from({ length: MAX_PENDING_INVITES + 3 }, (_, i) =>
                pendingInvite({ groupId: i.toString(16).padStart(32, '0') }),
            ),
            answered: [],
            sent: [],
        };

        expect(validatedInviteState(stored).pending).toHaveLength(MAX_PENDING_INVITES);
    });

    test('should_keep_one_pending_invitation_per_group', () => {
        const stored = {
            version: 1,
            pending: [pendingInvite(), pendingInvite({ inviteId: OTHER_INVITE_ID })],
            answered: [],
            sent: [],
        };

        expect(validatedInviteState(stored).pending).toEqual([pendingInvite()]);
    });
});

describe('loadInviteState and saveInviteState', () => {
    test('should_load_an_empty_state_from_an_empty_store', async () => {
        expect(await loadInviteState(makeGate() as never)).toEqual(emptyState());
    });

    test('should_load_what_was_saved', async () => {
        const gate = makeGate();
        const state = withReceivedInvite(emptyState(), pendingInvite(), []);

        await saveInviteState(gate as never, state);

        expect(await loadInviteState(gate as never)).toEqual(state);
    });

    test('should_drop_unusable_entries_when_loading', async () => {
        const gate = makeGate({ version: 1, pending: [{ groupId: 'nope' }], answered: [], sent: [] });

        expect(await loadInviteState(gate as never)).toEqual(emptyState());
    });
});
