// @vitest-environment node
//
// A client can hold several groups, each under its own ID and with a name.
// This is the storage for that: an index of the groups, one state record and
// one message record per group, and a one-time move of the single unnamed
// group that older builds stored.
//
// The gate is real and runs over fake-indexeddb; nothing is mocked.

import { describe, test, expect } from 'vitest';
import { IDBFactory } from 'fake-indexeddb';
import { StorageGate } from '../src/storage';
import {
    MAX_GROUPS,
    MAX_GROUP_NAME_LENGTH,
    addGroup,
    groupMessagesRecordId,
    groupStateRecordId,
    isGroupId,
    loadGroupIndex,
    newGroupId,
    replaceGroupId,
    setActiveGroup,
    validatedGroupIndex,
    validatedGroupName,
} from '../src/group_store';

async function openGate(): Promise<StorageGate> {
    const gate = new StorageGate({ indexedDB: new IDBFactory(), keyBytes: new Uint8Array(32).fill(7) });
    await gate.open();
    return gate;
}

const ID_A = 'a'.repeat(32);
const ID_B = 'b'.repeat(32);
const LEGACY_STATE = { members: [{ recipientId: 'peer', publicBytes: [5, 1, 2] }], blob: [9, 9, 9] };
const LEGACY_MESSAGES = [{ text: 'hello', sender: 'peer' }];

describe('newGroupId', () => {
    test('should_return_32_lowercase_hex_characters', () => {
        expect(newGroupId()).toMatch(/^[0-9a-f]{32}$/);
    });

    test('should_return_a_different_id_each_time', () => {
        expect(newGroupId()).not.toBe(newGroupId());
    });
});

describe('isGroupId', () => {
    test('should_accept_32_lowercase_hex_characters', () => {
        expect(isGroupId(ID_A)).toBe(true);
    });

    test('should_reject_31_characters', () => {
        expect(isGroupId('a'.repeat(31))).toBe(false);
    });

    test('should_reject_33_characters', () => {
        expect(isGroupId('a'.repeat(33))).toBe(false);
    });

    test('should_reject_uppercase_hex', () => {
        expect(isGroupId('A'.repeat(32))).toBe(false);
    });

    test('should_reject_a_non_string', () => {
        expect(isGroupId(12345)).toBe(false);
    });

    test('should_reject_an_id_with_a_record_separator', () => {
        expect(isGroupId('a'.repeat(31) + ':')).toBe(false);
    });
});

describe('validatedGroupName', () => {
    test('should_return_the_name_trimmed', () => {
        expect(validatedGroupName('  Book club  ')).toBe('Book club');
    });

    test('should_accept_a_name_of_the_maximum_length', () => {
        const name = 'n'.repeat(MAX_GROUP_NAME_LENGTH);

        expect(validatedGroupName(name)).toBe(name);
    });

    test('should_reject_a_name_one_over_the_maximum_length', () => {
        expect(() => validatedGroupName('n'.repeat(MAX_GROUP_NAME_LENGTH + 1))).toThrow('invalid group name');
    });

    test('should_reject_an_empty_name', () => {
        expect(() => validatedGroupName('')).toThrow('invalid group name');
    });

    test('should_reject_a_name_of_only_spaces', () => {
        expect(() => validatedGroupName('   ')).toThrow('invalid group name');
    });

    test('should_reject_a_name_with_a_control_character', () => {
        expect(() => validatedGroupName('Book\u0000club')).toThrow('invalid group name');
    });

    test('should_reject_a_name_with_a_line_break', () => {
        expect(() => validatedGroupName('Book\nclub')).toThrow('invalid group name');
    });

    test('should_reject_a_non_string', () => {
        expect(() => validatedGroupName(42)).toThrow('invalid group name');
    });

    test('should_reject_a_right_to_left_override', () => {
        expect(() => validatedGroupName('\u202egnp.evil')).toThrow('invalid group name');
    });

    test('should_reject_a_bidi_isolate', () => {
        expect(() => validatedGroupName('Book\u2066club')).toThrow('invalid group name');
    });

    test('should_reject_a_name_that_is_only_a_zero_width_space', () => {
        expect(() => validatedGroupName('\u200b')).toThrow('invalid group name');
    });

    test('should_reject_a_zero_width_joiner_inside_a_name', () => {
        expect(() => validatedGroupName('Book\u200dclub')).toThrow('invalid group name');
    });

    test('should_reject_a_line_separator', () => {
        expect(() => validatedGroupName('Book\u2028club')).toThrow('invalid group name');
    });

    test('should_reject_a_c1_control_character', () => {
        expect(() => validatedGroupName('Book\u0085club')).toThrow('invalid group name');
    });

    test('should_reject_a_name_that_is_only_a_blank_filler_character', () => {
        expect(() => validatedGroupName('\u3164')).toThrow('invalid group name');
    });

    test('should_reject_a_word_joiner', () => {
        expect(() => validatedGroupName('Book\u2060club')).toThrow('invalid group name');
    });

    test('should_reject_a_soft_hyphen', () => {
        expect(() => validatedGroupName('Book\u00adclub')).toThrow('invalid group name');
    });

    test('should_reject_a_byte_order_mark', () => {
        expect(() => validatedGroupName('\ufeffBook club')).toThrow('invalid group name');
    });

    test('should_reject_a_lone_surrogate', () => {
        expect(() => validatedGroupName('Book\ud800club')).toThrow('invalid group name');
    });

    test('should_accept_an_emoji_outside_the_basic_plane', () => {
        expect(validatedGroupName('Book club \u{1f4da}')).toBe('Book club \u{1f4da}');
    });

    test('should_accept_accented_and_non_latin_letters', () => {
        expect(validatedGroupName('Caf\u00e9 \u8aad\u66f8')).toBe('Caf\u00e9 \u8aad\u66f8');
    });

    test('should_return_a_decomposed_name_in_composed_form', () => {
        expect(validatedGroupName('Cafe\u0301')).toBe('Caf\u00e9');
    });

    test('should_trim_unicode_spaces_around_a_name', () => {
        expect(validatedGroupName('\u2003Book club\u00a0')).toBe('Book club');
    });

    test.each([
        ['a tag character', 'Book\u{e0041}club'],
        ['an emoji variation selector', 'Book\ufe0fclub'],
        ['a supplementary variation selector', 'Book\u{e0100}club'],
        ['a Mongolian variation selector', 'Book\u180bclub'],
        ['an invisible Khmer vowel', 'Book\u17b4club'],
        ['an invisible musical format character', 'Book\u{1d173}club'],
        ['an interlinear annotation mark', 'Book\ufff9club'],
        ['a shorthand format control', 'Book\u{1bca0}club'],
    ])('should_reject_%s_inside_a_name', (_label, name) => {
        expect(() => validatedGroupName(name)).toThrow('invalid group name');
    });

    test('should_reject_a_name_that_is_only_a_blank_braille_pattern', () => {
        expect(() => validatedGroupName('\u2800')).toThrow('invalid group name');
    });

    test('should_reject_a_heart_emoji_that_needs_a_variation_selector', () => {
        expect(() => validatedGroupName('Book club \u2764\ufe0f')).toThrow('invalid group name');
    });

    test('should_accept_a_heart_symbol_without_a_variation_selector', () => {
        expect(validatedGroupName('Book club \u2764')).toBe('Book club \u2764');
    });

    test('should_accept_a_braille_pattern_that_has_dots', () => {
        expect(validatedGroupName('\u2801')).toBe('\u2801');
    });
});

describe('validatedGroupIndex', () => {
    const entry = (id: string, name = 'Group') => ({ id, name, createdAt: 1 });

    test('should_return_an_empty_index_for_a_missing_record', () => {
        expect(validatedGroupIndex(null)).toEqual({ version: 1, groups: [], activeId: null });
    });

    test('should_return_an_empty_index_for_a_record_that_is_not_an_object', () => {
        expect(validatedGroupIndex('nonsense')).toEqual({ version: 1, groups: [], activeId: null });
    });

    test('should_keep_well_formed_groups_in_order', () => {
        const index = validatedGroupIndex({ version: 1, groups: [entry(ID_A), entry(ID_B)], activeId: ID_B });

        expect(index).toEqual({ version: 1, groups: [entry(ID_A), entry(ID_B)], activeId: ID_B });
    });

    test('should_drop_a_group_with_a_malformed_id', () => {
        const index = validatedGroupIndex({ version: 1, groups: [entry('nope'), entry(ID_B)], activeId: ID_B });

        expect(index.groups).toEqual([entry(ID_B)]);
    });

    test('should_drop_a_group_with_an_invalid_name', () => {
        const index = validatedGroupIndex({ version: 1, groups: [entry(ID_A, ''), entry(ID_B)], activeId: ID_B });

        expect(index.groups).toEqual([entry(ID_B)]);
    });

    test('should_drop_a_second_group_with_the_same_id', () => {
        const index = validatedGroupIndex({ version: 1, groups: [entry(ID_A, 'One'), entry(ID_A, 'Two')], activeId: ID_A });

        expect(index.groups).toEqual([entry(ID_A, 'One')]);
    });

    test('should_fall_back_to_the_first_group_when_the_active_id_is_unknown', () => {
        const index = validatedGroupIndex({ version: 1, groups: [entry(ID_A)], activeId: ID_B });

        expect(index.activeId).toBe(ID_A);
    });

    test('should_have_no_active_group_when_there_are_no_groups', () => {
        const index = validatedGroupIndex({ version: 1, groups: [], activeId: ID_A });

        expect(index.activeId).toBeNull();
    });

    test('should_replace_a_malformed_creation_time_with_zero', () => {
        const index = validatedGroupIndex({ version: 1, groups: [{ id: ID_A, name: 'Group', createdAt: 'soon' }], activeId: ID_A });

        expect(index.groups[0].createdAt).toBe(0);
    });

    test('should_keep_no_more_than_the_maximum_number_of_groups', () => {
        const groups = Array.from({ length: MAX_GROUPS + 1 }, (_, i) => entry(i.toString(16).padStart(32, '0')));

        expect(validatedGroupIndex({ version: 1, groups, activeId: null }).groups).toHaveLength(MAX_GROUPS);
    });

    test('should_return_an_empty_index_for_an_unknown_version', () => {
        const index = validatedGroupIndex({ version: 2, groups: [entry(ID_A)], activeId: ID_A });

        expect(index).toEqual({ version: 1, groups: [], activeId: null });
    });
});

describe('loadGroupIndex', () => {
    test('should_return_an_empty_index_for_a_fresh_database', async () => {
        const gate = await openGate();

        expect(await loadGroupIndex(gate)).toEqual({ version: 1, groups: [], activeId: null });
    });

    test('should_write_nothing_for_a_fresh_database', async () => {
        const gate = await openGate();

        await loadGroupIndex(gate);

        expect(await gate.exportAll()).toEqual([]);
    });

    test('should_return_the_index_that_addGroup_stored', async () => {
        const gate = await openGate();
        const added = await addGroup(gate, 'Book club');

        expect(await loadGroupIndex(gate)).toEqual(added.index);
    });
});

describe('loadGroupIndex moving the group an older build stored', () => {
    async function gateWithLegacyGroup(): Promise<StorageGate> {
        const gate = await openGate();
        await gate.put('session', 'group-state', LEGACY_STATE);
        await gate.put('messages', 'group-messages', LEGACY_MESSAGES);
        return gate;
    }

    test('should_list_the_old_group_as_the_one_active_group', async () => {
        const gate = await gateWithLegacyGroup();

        const index = await loadGroupIndex(gate);

        expect(index.groups).toHaveLength(1);
        expect(index.activeId).toBe(index.groups[0].id);
    });

    test('should_name_the_old_group_Group', async () => {
        const gate = await gateWithLegacyGroup();

        const index = await loadGroupIndex(gate);

        expect(index.groups[0].name).toBe('Group');
    });

    test('should_copy_the_old_state_under_the_new_group_id', async () => {
        const gate = await gateWithLegacyGroup();

        const index = await loadGroupIndex(gate);

        expect(await gate.get('session', groupStateRecordId(index.groups[0].id))).toEqual(LEGACY_STATE);
    });

    test('should_copy_the_old_messages_under_the_new_group_id', async () => {
        const gate = await gateWithLegacyGroup();

        const index = await loadGroupIndex(gate);

        expect(await gate.get('messages', groupMessagesRecordId(index.groups[0].id))).toEqual(LEGACY_MESSAGES);
    });

    test('should_clear_the_old_state_record_so_the_ratchet_is_not_kept_twice', async () => {
        const gate = await gateWithLegacyGroup();

        await loadGroupIndex(gate);

        expect(await gate.get('session', 'group-state')).toBeNull();
    });

    test('should_clear_the_old_messages_record', async () => {
        const gate = await gateWithLegacyGroup();

        await loadGroupIndex(gate);

        expect(await gate.get('messages', 'group-messages')).toBeNull();
    });

    test('should_return_the_same_group_on_a_second_load', async () => {
        const gate = await gateWithLegacyGroup();
        const first = await loadGroupIndex(gate);

        const second = await loadGroupIndex(gate);

        expect(second).toEqual(first);
    });

    test('should_move_an_old_group_that_has_no_messages', async () => {
        const gate = await openGate();
        await gate.put('session', 'group-state', LEGACY_STATE);

        const index = await loadGroupIndex(gate);

        expect(await gate.get('session', groupStateRecordId(index.groups[0].id))).toEqual(LEGACY_STATE);
        expect(await gate.get('messages', groupMessagesRecordId(index.groups[0].id))).toBeNull();
    });

    test('should_not_create_a_group_from_old_messages_alone', async () => {
        const gate = await openGate();
        await gate.put('messages', 'group-messages', LEGACY_MESSAGES);

        expect((await loadGroupIndex(gate)).groups).toEqual([]);
    });

    test('should_leave_old_records_alone_when_an_index_already_exists', async () => {
        const gate = await openGate();
        const added = await addGroup(gate, 'Book club');
        await gate.put('session', 'group-state', LEGACY_STATE);

        const index = await loadGroupIndex(gate);

        expect(index).toEqual(added.index);
        expect(await gate.get('session', 'group-state')).toEqual(LEGACY_STATE);
    });

    test('should_keep_the_old_group_when_a_group_is_added_before_the_first_load', async () => {
        const gate = await gateWithLegacyGroup();

        const { index } = await addGroup(gate, 'Book club');

        expect(index.groups.map((g) => g.name)).toEqual(['Group', 'Book club']);
    });
});

describe('addGroup', () => {
    test('should_return_the_new_group_with_a_well_formed_id_and_the_trimmed_name', async () => {
        const gate = await openGate();

        const { group } = await addGroup(gate, '  Book club ');

        expect(isGroupId(group.id)).toBe(true);
        expect(group.name).toBe('Book club');
    });

    test('should_make_the_new_group_the_active_one', async () => {
        const gate = await openGate();
        await addGroup(gate, 'First');

        const { group, index } = await addGroup(gate, 'Second');

        expect(index.activeId).toBe(group.id);
    });

    test('should_keep_earlier_groups_in_the_order_they_were_added', async () => {
        const gate = await openGate();
        await addGroup(gate, 'First');

        const { index } = await addGroup(gate, 'Second');

        expect(index.groups.map((g) => g.name)).toEqual(['First', 'Second']);
    });

    test('should_allow_two_groups_with_the_same_name', async () => {
        const gate = await openGate();
        const first = await addGroup(gate, 'Family');

        const second = await addGroup(gate, 'Family');

        expect(second.group.id).not.toBe(first.group.id);
        expect(second.index.groups).toHaveLength(2);
    });

    test('should_reject_an_invalid_name_and_store_nothing', async () => {
        const gate = await openGate();

        await expect(addGroup(gate, '   ')).rejects.toThrow('invalid group name');

        expect(await gate.exportAll()).toEqual([]);
    });

    test('should_use_the_id_the_caller_chose', async () => {
        const gate = await openGate();

        const { group, index } = await addGroup(gate, 'Book club', ID_A);

        expect(group.id).toBe(ID_A);
        expect(index.activeId).toBe(ID_A);
    });

    test('should_reject_a_malformed_chosen_id_and_store_nothing', async () => {
        const gate = await openGate();

        await expect(addGroup(gate, 'Book club', 'group-state')).rejects.toThrow('unknown group');

        expect(await gate.exportAll()).toEqual([]);
    });

    test('should_reject_a_chosen_id_that_is_already_listed', async () => {
        const gate = await openGate();
        const first = await addGroup(gate, 'Book club', ID_A);

        await expect(addGroup(gate, 'Family', ID_A)).rejects.toThrow('group already exists');

        expect(await loadGroupIndex(gate)).toEqual(first.index);
    });

    test('should_reject_a_group_beyond_the_maximum_and_keep_the_index_unchanged', async () => {
        const gate = await openGate();
        const groups = Array.from({ length: MAX_GROUPS }, (_, i) => ({
            id: i.toString(16).padStart(32, '0'),
            name: 'Group',
            createdAt: 1,
        }));
        await gate.put('session', 'group-index', { version: 1, groups, activeId: groups[0].id });

        await expect(addGroup(gate, 'One too many')).rejects.toThrow('too many groups');

        expect((await loadGroupIndex(gate)).groups).toHaveLength(MAX_GROUPS);
    });
});

describe('setActiveGroup', () => {
    test('should_make_an_existing_group_active_and_store_that', async () => {
        const gate = await openGate();
        const first = await addGroup(gate, 'First');
        await addGroup(gate, 'Second');

        await setActiveGroup(gate, first.group.id);

        expect((await loadGroupIndex(gate)).activeId).toBe(first.group.id);
    });

    test('should_reject_an_id_that_is_not_in_the_index', async () => {
        const gate = await openGate();
        const first = await addGroup(gate, 'First');

        await expect(setActiveGroup(gate, ID_B)).rejects.toThrow('unknown group');

        expect((await loadGroupIndex(gate)).activeId).toBe(first.group.id);
    });

    test('should_reject_a_malformed_id', async () => {
        const gate = await openGate();
        await addGroup(gate, 'First');

        await expect(setActiveGroup(gate, 'group-state')).rejects.toThrow('unknown group');
    });
});

describe('replaceGroupId', () => {
    const STATE = { members: [], blob: [1, 2, 3] };
    const MESSAGES = [{ text: 'hello' }];

    /** A gate holding one group under ID_A with a state and a history record. */
    async function gateWithGroupA() {
        const gate = await openGate();
        await addGroup(gate, 'First', ID_A);
        await gate.put('session', groupStateRecordId(ID_A), STATE);
        await gate.put('messages', groupMessagesRecordId(ID_A), MESSAGES);
        return gate;
    }

    test('should_list_the_group_under_its_new_id', async () => {
        const gate = await gateWithGroupA();

        await replaceGroupId(gate, ID_A, ID_B);

        expect((await loadGroupIndex(gate)).groups.map((group) => group.id)).toEqual([ID_B]);
    });

    test('should_keep_the_name_and_creation_time', async () => {
        const gate = await gateWithGroupA();
        const before = (await loadGroupIndex(gate)).groups[0];

        await replaceGroupId(gate, ID_A, ID_B);

        expect((await loadGroupIndex(gate)).groups[0]).toEqual({ ...before, id: ID_B });
    });

    test('should_move_the_state_record_to_the_new_id', async () => {
        const gate = await gateWithGroupA();

        await replaceGroupId(gate, ID_A, ID_B);

        expect(await gate.get('session', groupStateRecordId(ID_B))).toEqual(STATE);
    });

    test('should_move_the_message_history_to_the_new_id', async () => {
        const gate = await gateWithGroupA();

        await replaceGroupId(gate, ID_A, ID_B);

        expect(await gate.get('messages', groupMessagesRecordId(ID_B))).toEqual(MESSAGES);
    });

    test('should_leave_nothing_under_the_old_id', async () => {
        const gate = await gateWithGroupA();

        await replaceGroupId(gate, ID_A, ID_B);

        expect(await gate.get('session', groupStateRecordId(ID_A))).toBeNull();
        expect(await gate.get('messages', groupMessagesRecordId(ID_A))).toBeNull();
    });

    test('should_keep_the_group_open_when_it_was_the_open_one', async () => {
        const gate = await gateWithGroupA();

        await replaceGroupId(gate, ID_A, ID_B);

        expect((await loadGroupIndex(gate)).activeId).toBe(ID_B);
    });

    test('should_leave_another_open_group_open', async () => {
        const gate = await gateWithGroupA();
        const other = await addGroup(gate, 'Second');

        await replaceGroupId(gate, ID_A, ID_B);

        expect((await loadGroupIndex(gate)).activeId).toBe(other.group.id);
    });

    test('should_keep_the_groups_in_their_order', async () => {
        const gate = await gateWithGroupA();
        const other = await addGroup(gate, 'Second');

        await replaceGroupId(gate, ID_A, ID_B);

        expect((await loadGroupIndex(gate)).groups.map((group) => group.id)).toEqual([ID_B, other.group.id]);
    });

    test('should_move_a_group_that_has_no_message_history', async () => {
        const gate = await openGate();
        await addGroup(gate, 'First', ID_A);
        await gate.put('session', groupStateRecordId(ID_A), STATE);

        await replaceGroupId(gate, ID_A, ID_B);

        expect(await gate.get('session', groupStateRecordId(ID_B))).toEqual(STATE);
        expect(await gate.get('messages', groupMessagesRecordId(ID_B))).toBeNull();
    });

    test('should_reject_an_old_id_that_is_not_in_the_index', async () => {
        const gate = await openGate();
        await addGroup(gate, 'First');

        await expect(replaceGroupId(gate, ID_A, ID_B)).rejects.toThrow('unknown group');
    });

    test('should_reject_a_new_id_another_group_already_has', async () => {
        const gate = await gateWithGroupA();
        await addGroup(gate, 'Second', ID_B);

        await expect(replaceGroupId(gate, ID_A, ID_B)).rejects.toThrow('group already exists');

        expect(await gate.get('session', groupStateRecordId(ID_A))).toEqual(STATE);
    });

    test('should_reject_a_malformed_new_id', async () => {
        const gate = await gateWithGroupA();

        await expect(replaceGroupId(gate, ID_A, 'group-state')).rejects.toThrow('unknown group');

        expect((await loadGroupIndex(gate)).groups.map((group) => group.id)).toEqual([ID_A]);
    });

    test('should_reject_a_new_id_equal_to_the_old_one', async () => {
        const gate = await gateWithGroupA();

        await expect(replaceGroupId(gate, ID_A, ID_A)).rejects.toThrow('group already exists');

        expect(await gate.get('session', groupStateRecordId(ID_A))).toEqual(STATE);
    });
});

describe('group record ids', () => {
    test('should_keep_two_groups_state_records_apart', () => {
        expect(groupStateRecordId(ID_A)).not.toBe(groupStateRecordId(ID_B));
    });

    test('should_keep_a_groups_state_and_message_records_apart', () => {
        expect(groupStateRecordId(ID_A)).not.toBe(groupMessagesRecordId(ID_A));
    });

    test('should_refuse_to_build_a_state_record_id_from_a_malformed_group_id', () => {
        expect(() => groupStateRecordId('group-state')).toThrow('unknown group');
    });

    test('should_refuse_to_build_a_messages_record_id_from_a_malformed_group_id', () => {
        expect(() => groupMessagesRecordId('')).toThrow('unknown group');
    });
});
