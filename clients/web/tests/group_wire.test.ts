import { describe, expect, test } from 'vitest';
import {
    GROUP_FRAME_HEADER_LENGTH,
    GROUP_PAYLOAD_HEADER_LENGTH,
    MAX_GROUP_REVISION,
    decodeGroupFrame,
    decodeGroupPayload,
    encodeGroupFrame,
    encodeGroupPayload,
    groupIdFromBytes,
    groupIdToBytes,
    type GroupPayload,
} from '../src/group_wire';

const GROUP_ID = '00112233445566778899aabbccddeeff';

/** A 33-byte identity key: the type byte, then `fill` 32 times. */
function key(fill: number): Uint8Array {
    const bytes = new Uint8Array(33).fill(fill);
    bytes[0] = 0x05;
    return bytes;
}

const SENDER_KEY = key(0x21);
const SIGNATURE = new Uint8Array(64).fill(0x5c);
const CIPHERTEXT = new Uint8Array([9, 8, 7]);

function frame(): Uint8Array {
    return encodeGroupFrame({ groupId: GROUP_ID, senderKey: SENDER_KEY, signature: SIGNATURE, ciphertext: CIPHERTEXT });
}

describe('group ID bytes', () => {
    test('should_turn_a_group_id_into_its_16_bytes', () => {
        expect(Array.from(groupIdToBytes(GROUP_ID))).toEqual([
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
        ]);
    });

    test('should_turn_16_bytes_back_into_the_group_id', () => {
        expect(groupIdFromBytes(groupIdToBytes(GROUP_ID))).toBe(GROUP_ID);
    });

    test('should_refuse_a_malformed_group_id', () => {
        expect(() => groupIdToBytes('not-a-group-id')).toThrow('invalid group id');
    });

    test('should_refuse_an_upper_case_group_id', () => {
        expect(() => groupIdToBytes(GROUP_ID.toUpperCase())).toThrow('invalid group id');
    });

    test('should_refuse_15_bytes', () => {
        expect(() => groupIdFromBytes(new Uint8Array(15))).toThrow('invalid group id');
    });

    test('should_refuse_17_bytes', () => {
        expect(() => groupIdFromBytes(new Uint8Array(17))).toThrow('invalid group id');
    });
});

describe('group frame', () => {
    test('should_have_a_115_byte_header', () => {
        expect(GROUP_FRAME_HEADER_LENGTH).toBe(115);
    });

    test('should_start_with_the_marker_and_version', () => {
        expect(Array.from(frame().subarray(0, 2))).toEqual([0x47, 0x01]);
    });

    test('should_put_the_group_id_after_the_version', () => {
        expect(groupIdFromBytes(frame().subarray(2, 18))).toBe(GROUP_ID);
    });

    test('should_put_the_sender_key_after_the_group_id', () => {
        expect(frame().subarray(18, 51)).toEqual(SENDER_KEY);
    });

    test('should_put_the_signature_after_the_sender_key', () => {
        expect(frame().subarray(51, 115)).toEqual(SIGNATURE);
    });

    test('should_put_the_ciphertext_last', () => {
        expect(frame().subarray(115)).toEqual(CIPHERTEXT);
    });

    test('should_decode_what_it_encoded', () => {
        expect(decodeGroupFrame(frame())).toEqual({
            groupId: GROUP_ID,
            senderKey: SENDER_KEY,
            signature: SIGNATURE,
            ciphertext: CIPHERTEXT,
        });
    });

    test('should_return_copies_that_do_not_alias_the_input', () => {
        const bytes = frame();
        const decoded = decodeGroupFrame(bytes);
        bytes.fill(0);

        expect(decoded?.ciphertext).toEqual(CIPHERTEXT);
    });

    test('should_refuse_to_encode_a_malformed_group_id', () => {
        expect(() =>
            encodeGroupFrame({ groupId: 'nope', senderKey: SENDER_KEY, signature: SIGNATURE, ciphertext: CIPHERTEXT }),
        ).toThrow('invalid group frame');
    });

    test('should_refuse_to_encode_a_32_byte_sender_key', () => {
        expect(() =>
            encodeGroupFrame({
                groupId: GROUP_ID,
                senderKey: SENDER_KEY.subarray(0, 32),
                signature: SIGNATURE,
                ciphertext: CIPHERTEXT,
            }),
        ).toThrow('invalid group frame');
    });

    test('should_refuse_to_encode_a_sender_key_with_the_wrong_type_byte', () => {
        const wrongType = key(0x21);
        wrongType[0] = 0x07;

        expect(() =>
            encodeGroupFrame({ groupId: GROUP_ID, senderKey: wrongType, signature: SIGNATURE, ciphertext: CIPHERTEXT }),
        ).toThrow('invalid group frame');
    });

    test('should_refuse_to_encode_a_63_byte_signature', () => {
        expect(() =>
            encodeGroupFrame({
                groupId: GROUP_ID,
                senderKey: SENDER_KEY,
                signature: SIGNATURE.subarray(0, 63),
                ciphertext: CIPHERTEXT,
            }),
        ).toThrow('invalid group frame');
    });

    test('should_refuse_to_encode_an_empty_ciphertext', () => {
        expect(() =>
            encodeGroupFrame({
                groupId: GROUP_ID,
                senderKey: SENDER_KEY,
                signature: SIGNATURE,
                ciphertext: new Uint8Array(0),
            }),
        ).toThrow('invalid group frame');
    });

    test('should_decode_a_frame_with_a_one_byte_ciphertext', () => {
        const bytes = frame().subarray(0, GROUP_FRAME_HEADER_LENGTH + 1);

        expect(decodeGroupFrame(bytes)?.ciphertext).toEqual(new Uint8Array([9]));
    });

    test('should_reject_a_frame_with_no_ciphertext', () => {
        expect(decodeGroupFrame(frame().subarray(0, GROUP_FRAME_HEADER_LENGTH))).toBeNull();
    });

    test('should_reject_empty_input', () => {
        expect(decodeGroupFrame(new Uint8Array(0))).toBeNull();
    });

    test('should_reject_another_marker', () => {
        const bytes = frame();
        bytes[0] = 0x48;

        expect(decodeGroupFrame(bytes)).toBeNull();
    });

    test('should_reject_another_version', () => {
        const bytes = frame();
        bytes[1] = 0x02;

        expect(decodeGroupFrame(bytes)).toBeNull();
    });

    test('should_reject_a_sender_key_with_the_wrong_type_byte', () => {
        const bytes = frame();
        bytes[18] = 0x07;

        expect(decodeGroupFrame(bytes)).toBeNull();
    });

    test('should_reject_an_unframed_group_ciphertext', () => {
        expect(decodeGroupFrame(new Uint8Array(200).fill(0x33))).toBeNull();
    });
});

const MESSAGE_ID = '0f1e2d3c4b5a69788796a5b4c3d2e1f0';

const PAYLOAD: GroupPayload = {
    groupId: GROUP_ID,
    senderKey: SENDER_KEY,
    messageId: MESSAGE_ID,
    revision: 3,
    sentAt: 1_800_000_000_000,
    text: 'hello group',
};

describe('group payload', () => {
    test('should_have_a_78_byte_header', () => {
        expect(GROUP_PAYLOAD_HEADER_LENGTH).toBe(78);
    });

    test('should_decode_what_it_encoded', () => {
        expect(decodeGroupPayload(encodeGroupPayload(PAYLOAD))).toEqual(PAYLOAD);
    });

    test('should_start_with_the_version_then_group_id_then_sender_key', () => {
        const bytes = encodeGroupPayload(PAYLOAD);

        expect(Array.from(bytes.subarray(0, 50))).toEqual([0x01, ...groupIdToBytes(GROUP_ID), ...SENDER_KEY]);
    });

    test('should_put_the_message_id_after_the_sender_key', () => {
        expect(groupIdFromBytes(encodeGroupPayload(PAYLOAD).subarray(50, 66))).toBe(MESSAGE_ID);
    });

    test('should_write_the_revision_as_four_big_endian_bytes', () => {
        const bytes = encodeGroupPayload({ ...PAYLOAD, revision: 0x01020304 });

        expect(Array.from(bytes.subarray(66, 70))).toEqual([0x01, 0x02, 0x03, 0x04]);
    });

    test('should_write_the_sent_time_as_eight_big_endian_bytes', () => {
        const bytes = encodeGroupPayload({ ...PAYLOAD, sentAt: 0x0102030405 });

        expect(Array.from(bytes.subarray(70, 78))).toEqual([0, 0, 0, 0x01, 0x02, 0x03, 0x04, 0x05]);
    });

    test('should_carry_the_text_as_utf8_after_the_header', () => {
        const bytes = encodeGroupPayload({ ...PAYLOAD, text: 'caf\u00e9' });

        expect(Array.from(bytes.subarray(78))).toEqual([0x63, 0x61, 0x66, 0xc3, 0xa9]);
    });

    test('should_carry_empty_text', () => {
        expect(decodeGroupPayload(encodeGroupPayload({ ...PAYLOAD, text: '' }))?.text).toBe('');
    });

    test('should_keep_a_byte_order_mark_at_the_start_of_the_text', () => {
        expect(decodeGroupPayload(encodeGroupPayload({ ...PAYLOAD, text: '\ufeffhi' }))?.text).toBe('\ufeffhi');
    });

    test('should_carry_the_highest_revision', () => {
        const payload = { ...PAYLOAD, revision: MAX_GROUP_REVISION };

        expect(decodeGroupPayload(encodeGroupPayload(payload))?.revision).toBe(4294967295);
    });

    test('should_carry_the_latest_sent_time_a_number_can_hold', () => {
        const payload = { ...PAYLOAD, sentAt: Number.MAX_SAFE_INTEGER };

        expect(decodeGroupPayload(encodeGroupPayload(payload))?.sentAt).toBe(Number.MAX_SAFE_INTEGER);
    });

    test('should_carry_a_sent_time_of_zero', () => {
        expect(decodeGroupPayload(encodeGroupPayload({ ...PAYLOAD, sentAt: 0 }))?.sentAt).toBe(0);
    });

    test.each([
        ['a malformed group id', { groupId: 'nope' }],
        ['a 32-byte sender key', { senderKey: SENDER_KEY.subarray(0, 32) }],
        ['a malformed message id', { messageId: 'nope' }],
        ['revision zero', { revision: 0 }],
        ['a revision one past the highest', { revision: MAX_GROUP_REVISION + 1 }],
        ['a fractional revision', { revision: 1.5 }],
        ['a negative sent time', { sentAt: -1 }],
        ['a fractional sent time', { sentAt: 1.5 }],
        ['a sent time beyond the safe integer range', { sentAt: Number.MAX_SAFE_INTEGER + 1 }],
        ['text with half a surrogate pair', { text: 'hi\ud800' }],
    ])('should_refuse_to_encode_%s', (_label, change) => {
        expect(() => encodeGroupPayload({ ...PAYLOAD, ...change })).toThrow('invalid group payload');
    });

    test('should_reject_a_payload_one_byte_shorter_than_its_header', () => {
        expect(decodeGroupPayload(encodeGroupPayload({ ...PAYLOAD, text: '' }).subarray(0, 77))).toBeNull();
    });

    test('should_reject_another_version', () => {
        const bytes = encodeGroupPayload(PAYLOAD);
        bytes[0] = 0x02;

        expect(decodeGroupPayload(bytes)).toBeNull();
    });

    test('should_reject_a_sender_key_with_the_wrong_type_byte', () => {
        const bytes = encodeGroupPayload(PAYLOAD);
        bytes[17] = 0x07;

        expect(decodeGroupPayload(bytes)).toBeNull();
    });

    test('should_reject_revision_zero', () => {
        const bytes = encodeGroupPayload({ ...PAYLOAD, revision: 1 });
        bytes[69] = 0x00;

        expect(decodeGroupPayload(bytes)).toBeNull();
    });

    test('should_reject_a_sent_time_beyond_the_safe_integer_range', () => {
        const bytes = encodeGroupPayload(PAYLOAD);
        bytes.fill(0xff, 70, 78);

        expect(decodeGroupPayload(bytes)).toBeNull();
    });

    test('should_reject_text_that_is_not_utf8', () => {
        const bytes = new Uint8Array([...encodeGroupPayload({ ...PAYLOAD, text: '' }), 0xff, 0xfe]);

        expect(decodeGroupPayload(bytes)).toBeNull();
    });

    test('should_reject_bare_text_from_a_build_without_the_payload_header', () => {
        expect(decodeGroupPayload(new TextEncoder().encode('hello group'))).toBeNull();
    });
});

describe('identity key encoding', () => {
    test('should_reject_a_frame_whose_sender_key_has_its_top_bit_set', () => {
        const bytes = frame();
        bytes[50] |= 0x80;

        expect(decodeGroupFrame(bytes)).toBeNull();
    });

    test('should_reject_a_frame_whose_sender_key_equals_the_field_modulus', () => {
        const bytes = frame();
        bytes.fill(0xff, 19, 50);
        bytes[19] = 0xed;
        bytes[50] = 0x7f;

        expect(decodeGroupFrame(bytes)).toBeNull();
    });

    test('should_accept_a_frame_whose_sender_key_is_one_below_the_field_modulus', () => {
        const bytes = frame();
        bytes.fill(0xff, 19, 50);
        bytes[19] = 0xec;
        bytes[50] = 0x7f;

        expect(decodeGroupFrame(bytes)?.groupId).toBe(GROUP_ID);
    });
});
