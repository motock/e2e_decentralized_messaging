import { describe, expect, test } from 'vitest';
import {
    MAX_GROUP_CONTROL_LENGTH,
    MAX_INVITED_MEMBERS,
    decodeGroupControl,
    encodeDirectText,
    encodeGroupControl,
    isGroupControl,
    isSendableDirectText,
    type GroupControl,
} from '../src/group_control';

const GROUP_ID = '00112233445566778899aabbccddeeff';
const INVITE_ID = 'ffeeddccbbaa99887766554433221100';
const SALT = '0123456789abcdef0123456789abcdef';

/** A 33-byte identity key: the type byte, then `fill` 32 times. */
function key(fill: number): Uint8Array {
    const bytes = new Uint8Array(33).fill(fill);
    bytes[0] = 0x05;
    return bytes;
}

/** The recipient ID (canonical base64) of `key(fill)`. */
function recipientId(fill: number): string {
    return btoa(String.fromCharCode(...key(fill)));
}

const INVITE: GroupControl = {
    type: 'invite',
    groupId: GROUP_ID,
    salt: SALT,
    inviteId: INVITE_ID,
    revision: 1,
    name: 'Book club',
    members: [recipientId(1), recipientId(2)],
};

/** A control message whose JSON body is exactly `json`. */
function control(json: string): Uint8Array {
    const body = new TextEncoder().encode(json);
    const bytes = new Uint8Array(2 + body.length);
    bytes[1] = 0x01;
    bytes.set(body, 2);
    return bytes;
}

/** The JSON body of an encoded control message. */
function bodyOf(bytes: Uint8Array): string {
    return new TextDecoder().decode(bytes.subarray(2));
}

describe('member key encoding', () => {
    test('should_reject_a_member_key_with_its_top_bit_set', () => {
        expect(() => encodeGroupControl({ ...INVITE, members: [recipientId(0x80)] })).toThrow(
            'invalid group control message',
        );
    });

    test('should_reject_a_member_key_equal_to_the_field_modulus', () => {
        const modulus = new Uint8Array(33).fill(0xff);
        modulus.set([0x05, 0xed]);
        modulus[32] = 0x7f;
        const member = btoa(String.fromCharCode(...modulus));

        expect(() => encodeGroupControl({ ...INVITE, members: [member] })).toThrow('invalid group control message');
    });

    test('should_accept_a_member_key_one_below_the_field_modulus', () => {
        const largest = new Uint8Array(33).fill(0xff);
        largest.set([0x05, 0xec]);
        largest[32] = 0x7f;
        const member = btoa(String.fromCharCode(...largest));

        expect(decodeGroupControl(encodeGroupControl({ ...INVITE, members: [member] }))).toEqual({
            ...INVITE,
            members: [member],
        });
    });
});

describe('group control: encoding', () => {
    test('should_start_with_a_zero_byte_and_the_version', () => {
        expect(Array.from(encodeGroupControl(INVITE).subarray(0, 2))).toEqual([0x00, 0x01]);
    });

    test('should_encode_an_invite_with_its_keys_in_a_fixed_order', () => {
        expect(bodyOf(encodeGroupControl(INVITE))).toBe(
            `{"type":"invite","groupId":"${GROUP_ID}","salt":"${SALT}","inviteId":"${INVITE_ID}","revision":1,` +
                `"name":"Book club","members":["${recipientId(1)}","${recipientId(2)}"]}`,
        );
    });

    test('should_encode_the_same_bytes_whatever_order_the_caller_listed_the_keys_in', () => {
        const reordered = { members: INVITE.members, name: 'Book club', revision: 1, inviteId: INVITE_ID, salt: SALT, groupId: GROUP_ID, type: 'invite' } as GroupControl;

        expect(encodeGroupControl(reordered)).toEqual(encodeGroupControl(INVITE));
    });

    test('should_encode_a_join_answer', () => {
        expect(bodyOf(encodeGroupControl({ type: 'join', groupId: GROUP_ID, inviteId: INVITE_ID }))).toBe(
            `{"type":"join","groupId":"${GROUP_ID}","inviteId":"${INVITE_ID}"}`,
        );
    });

    test('should_encode_a_members_update', () => {
        expect(
            bodyOf(encodeGroupControl({ type: 'members', groupId: GROUP_ID, revision: 2, members: [recipientId(1)] })),
        ).toBe(`{"type":"members","groupId":"${GROUP_ID}","revision":2,"members":["${recipientId(1)}"]}`);
    });

    test('should_refuse_to_encode_an_invalid_message', () => {
        expect(() => encodeGroupControl({ ...INVITE, name: '' } as GroupControl)).toThrow(
            'invalid group control message',
        );
    });

    test('should_refuse_to_encode_a_message_with_an_extra_field', () => {
        expect(() => encodeGroupControl({ ...INVITE, sender: recipientId(1) } as unknown as GroupControl)).toThrow(
            'invalid group control message',
        );
    });
});

describe('group control: decoding', () => {
    test('should_decode_an_invite', () => {
        expect(decodeGroupControl(encodeGroupControl(INVITE))).toEqual(INVITE);
    });

    test.each(['join', 'decline', 'leave'] as const)('should_decode_a_%s_answer', (type) => {
        const answer: GroupControl = { type, groupId: GROUP_ID, inviteId: INVITE_ID };

        expect(decodeGroupControl(encodeGroupControl(answer))).toEqual(answer);
    });

    test('should_decode_a_members_update', () => {
        const update: GroupControl = { type: 'members', groupId: GROUP_ID, revision: 7, members: [recipientId(3)] };

        expect(decodeGroupControl(encodeGroupControl(update))).toEqual(update);
    });

    test('should_decode_an_invite_with_the_most_members_allowed', () => {
        const members = Array.from({ length: MAX_INVITED_MEMBERS }, (_, i) => recipientId(i));
        const invite: GroupControl = { ...INVITE, members };

        expect(decodeGroupControl(encodeGroupControl(invite))).toEqual(invite);
    });

    test('should_allow_64_members', () => {
        expect(MAX_INVITED_MEMBERS).toBe(64);
    });

    test('should_refuse_to_encode_one_member_too_many', () => {
        const members = Array.from({ length: MAX_INVITED_MEMBERS + 1 }, (_, i) => recipientId(i));

        expect(() => encodeGroupControl({ ...INVITE, members } as GroupControl)).toThrow(
            'invalid group control message',
        );
    });

    test('should_reject_empty_input', () => {
        expect(decodeGroupControl(new Uint8Array(0))).toBeNull();
    });

    test('should_reject_a_lone_zero_byte', () => {
        expect(decodeGroupControl(new Uint8Array([0]))).toBeNull();
    });

    test('should_reject_ordinary_message_text', () => {
        expect(decodeGroupControl(new TextEncoder().encode('{"type":"join"}'))).toBeNull();
    });

    test('should_reject_another_version', () => {
        const bytes = encodeGroupControl(INVITE);
        bytes[1] = 0x02;

        expect(decodeGroupControl(bytes)).toBeNull();
    });

    test('should_reject_a_body_that_is_not_json', () => {
        expect(decodeGroupControl(control('not json'))).toBeNull();
    });

    test('should_reject_a_body_that_is_not_utf8', () => {
        expect(decodeGroupControl(new Uint8Array([0x00, 0x01, 0xff, 0xfe]))).toBeNull();
    });

    test('should_reject_a_message_longer_than_the_limit', () => {
        const padded = `{"type":"join","groupId":"${GROUP_ID}","inviteId":"${INVITE_ID}"}`.padEnd(MAX_GROUP_CONTROL_LENGTH, ' ');

        expect(decodeGroupControl(control(padded))).toBeNull();
    });

    test.each([
        ['a JSON array', '[]'],
        ['a JSON null', 'null'],
        ['a JSON string', '"invite"'],
        ['an unknown type', `{"type":"kick","groupId":"${GROUP_ID}","inviteId":"${INVITE_ID}"}`],
        ['a missing type', `{"groupId":"${GROUP_ID}","inviteId":"${INVITE_ID}"}`],
        ['a __proto__ key', `{"type":"join","groupId":"${GROUP_ID}","inviteId":"${INVITE_ID}","__proto__":{}}`],
        ['deeply nested arrays', '['.repeat(4000)],
        ['a prototype key as the type', `{"type":"constructor","groupId":"${GROUP_ID}","inviteId":"${INVITE_ID}"}`],
        ['a missing group id', `{"type":"join","inviteId":"${INVITE_ID}"}`],
        ['an upper-case group id', `{"type":"join","groupId":"${GROUP_ID.toUpperCase()}","inviteId":"${INVITE_ID}"}`],
        ['a short group id', `{"type":"join","groupId":"0011","inviteId":"${INVITE_ID}"}`],
        ['an answer without an invite id', `{"type":"join","groupId":"${GROUP_ID}"}`],
        ['an answer with a short invite id', `{"type":"join","groupId":"${GROUP_ID}","inviteId":"ff"}`],
        ['an answer with a numeric invite id', `{"type":"join","groupId":"${GROUP_ID}","inviteId":7}`],
        ['an answer with an extra field', `{"type":"join","groupId":"${GROUP_ID}","inviteId":"${INVITE_ID}","sender":"x"}`],
        ['an answer with its keys in another order', `{"groupId":"${GROUP_ID}","type":"join","inviteId":"${INVITE_ID}"}`],
        ['an answer with a repeated key', `{"type":"leave","type":"join","groupId":"${GROUP_ID}","inviteId":"${INVITE_ID}"}`],
        ['an answer with whitespace in the body', `{"type":"join", "groupId":"${GROUP_ID}","inviteId":"${INVITE_ID}"}`],
        ['an answer after a byte order mark', `\ufeff{"type":"join","groupId":"${GROUP_ID}","inviteId":"${INVITE_ID}"}`],
        ['an answer with an escaped character', `{"type":"jo\\u0069n","groupId":"${GROUP_ID}","inviteId":"${INVITE_ID}"}`],
    ])('should_reject_%s', (_label, json) => {
        expect(decodeGroupControl(control(json))).toBeNull();
    });

    /** The body of INVITE with one field replaced by raw JSON, or removed when `raw` is null. */
    function inviteWith(field: string, raw: string | null): string {
        const fields: Record<string, string> = {
            type: '"invite"',
            groupId: `"${GROUP_ID}"`,
            salt: `"${SALT}"`,
            inviteId: `"${INVITE_ID}"`,
            revision: '1',
            name: '"Book club"',
            members: `["${recipientId(1)}","${recipientId(2)}"]`,
        };
        return `{${Object.entries(fields)
            .filter(([name]) => !(name === field && raw === null))
            .map(([name, value]) => `"${name}":${name === field ? raw : value}`)
            .join(',')}}`;
    }

    test('should_accept_the_invite_the_rejection_cases_are_built_from', () => {
        expect(decodeGroupControl(control(inviteWith('none', null)))).toEqual(INVITE);
    });

    test.each([
        ['no salt', 'salt', null],
        ['a short salt', 'salt', '"0123"'],
        ['an upper-case salt', 'salt', `"${SALT.toUpperCase()}"`],
        ['no invite id', 'inviteId', null],
        ['a short invite id', 'inviteId', '"ff"'],
        ['no revision', 'revision', null],
        ['revision zero', 'revision', '0'],
        ['a negative revision', 'revision', '-1'],
        ['a fractional revision', 'revision', '1.5'],
        ['a revision written as a string', 'revision', '"1"'],
        ['a revision written with an exponent', 'revision', '1e0'],
        ['a revision one past the highest', 'revision', '4294967296'],
        ['a decomposed name', 'name', '"Cafe\u0301"'],
        ['a list of 65 members', 'members', `[${Array.from({ length: 65 }, (_, i) => `"${recipientId(i)}"`).join(',')}]`],
        ['no name', 'name', null],
        ['an empty name', 'name', '""'],
        ['a name with surrounding spaces', 'name', '" Book club "'],
        ['a name with a right-to-left override', 'name', '"\u202eBook club"'],
        ['a name of 65 characters', 'name', `"${'a'.repeat(65)}"`],
        ['a numeric name', 'name', '42'],
        ['no members', 'members', null],
        ['an empty member list', 'members', '[]'],
        ['members that are not a list', 'members', `"${recipientId(1)}"`],
        ['a member that is not a string', 'members', '[1]'],
        ['a member that is not base64', 'members', '["!!!"]'],
        ['a member that decodes to 32 bytes', 'members', `["${btoa(String.fromCharCode(...key(1).subarray(0, 32)))}"]`],
        ['a member with the wrong type byte', 'members', `["${btoa(String.fromCharCode(...new Uint8Array(33).fill(7)))}"]`],
        ['a member in non-canonical base64', 'members', `[" ${recipientId(1)}"]`],
        ['the same member twice', 'members', `["${recipientId(1)}","${recipientId(1)}"]`],
    ])('should_reject_an_invite_with_%s', (_label, field, raw) => {
        expect(decodeGroupControl(control(inviteWith(field, raw)))).toBeNull();
    });

    test('should_accept_an_invite_at_the_highest_revision', () => {
        expect(decodeGroupControl(control(inviteWith('revision', '4294967295')))?.type).toBe('invite');
    });

    test('should_reject_a_members_update_with_revision_zero', () => {
        expect(
            decodeGroupControl(
                control(`{"type":"members","groupId":"${GROUP_ID}","revision":0,"members":["${recipientId(1)}"]}`),
            ),
        ).toBeNull();
    });

    test('should_reject_a_members_update_that_carries_a_name', () => {
        expect(
            decodeGroupControl(
                control(
                    `{"type":"members","groupId":"${GROUP_ID}","revision":2,"name":"x","members":["${recipientId(1)}"]}`,
                ),
            ),
        ).toBeNull();
    });
});

describe('telling control messages from text', () => {
    test('should_recognise_a_control_message', () => {
        expect(isGroupControl(encodeGroupControl(INVITE))).toBe(true);
    });

    test('should_treat_a_malformed_message_that_starts_with_zero_as_control', () => {
        expect(isGroupControl(new Uint8Array([0x00, 0x63, 0x64]))).toBe(true);
    });

    test('should_not_treat_ordinary_text_as_control', () => {
        expect(isGroupControl(new TextEncoder().encode('hello'))).toBe(false);
    });

    test('should_not_treat_an_empty_plaintext_as_control', () => {
        expect(isGroupControl(new Uint8Array(0))).toBe(false);
    });

    test('should_allow_ordinary_text_to_be_sent', () => {
        expect(isSendableDirectText('hello')).toBe(true);
    });

    test('should_allow_empty_text_to_be_sent', () => {
        expect(isSendableDirectText('')).toBe(true);
    });

    test('should_refuse_text_that_starts_with_a_zero_character', () => {
        expect(isSendableDirectText('\u0000{"type":"invite"}')).toBe(false);
    });

    test('should_refuse_text_whose_zero_character_follows_spaces_a_caller_might_trim', () => {
        expect(isSendableDirectText('  \u0000{"type":"invite"}')).toBe(false);
    });

    test('should_refuse_text_with_a_zero_character_anywhere', () => {
        expect(isSendableDirectText('hello\u0000')).toBe(false);
    });

    test('should_encode_ordinary_text_as_utf8', () => {
        expect(Array.from(encodeDirectText('caf\u00e9'))).toEqual([0x63, 0x61, 0x66, 0xc3, 0xa9]);
    });

    test('should_never_encode_text_that_would_read_as_a_control_message', () => {
        expect(() => encodeDirectText('\u0000{"type":"invite"}')).toThrow('message text cannot be sent');
    });

    test('should_refuse_text_with_half_a_surrogate_pair', () => {
        expect(() => encodeDirectText('hi\ud800')).toThrow('message text cannot be sent');
    });

    test('should_encode_text_that_a_receiver_does_not_take_for_control', () => {
        expect(isGroupControl(encodeDirectText('hello'))).toBe(false);
    });
});
