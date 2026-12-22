import { beforeEach, describe, expect, test, vi } from 'vitest';

/**
 * The core is replaced by a stand-in signature: bytes mixed from the signer's
 * key, the group ID and the ciphertext, so a frame verifies only for the key,
 * group and ciphertext it was signed with. The real signature is tested in
 * the core (core/protocol/src/group_frame.rs) and through the app in
 * tests/group_attribution.test.tsx.
 */
const core = vi.hoisted(() => {
    const standInSignature = (key: Uint8Array, groupId: Uint8Array, ciphertext: Uint8Array) =>
        Uint8Array.from(
            { length: 64 },
            (_, i) => key[i % key.length] ^ groupId[i % groupId.length] ^ ciphertext[i % ciphertext.length] ^ i,
        );
    return {
        sign_group_frame: vi.fn(
            (identity: { public_bytes(): Uint8Array }, groupId: Uint8Array, ciphertext: Uint8Array) =>
                standInSignature(identity.public_bytes(), groupId, ciphertext),
        ),
        verify_group_frame: vi.fn(
            (senderKey: Uint8Array, groupId: Uint8Array, ciphertext: Uint8Array, signature: Uint8Array) => {
                const expected = standInSignature(senderKey, groupId, ciphertext);
                if (signature.length !== 64 || signature.some((byte, i) => byte !== expected[i])) {
                    throw new Error('BadSignature');
                }
            },
        ),
    };
});

vi.mock('../../../core/bindings/wasm/pkg/index.js', () => ({
    sign_group_frame: core.sign_group_frame,
    verify_group_frame: core.verify_group_frame,
    IdentityHandle: class {},
}));

import { findFrameSender, openGroupFrame, readGroupPayload, signGroupFrame } from './group_message';
import { decodeGroupFrame, encodeGroupPayload, groupIdToBytes, type GroupFrame } from './group_wire';

const GROUP_ID = '00112233445566778899aabbccddeeff';
const OTHER_GROUP_ID = 'ffeeddccbbaa99887766554433221100';
const MESSAGE_ID = '0f1e2d3c4b5a69788796a5b4c3d2e1f0';
const CIPHERTEXT = new Uint8Array([9, 8, 7, 6]);

/** A 33-byte identity key: the type byte, then `fill` 32 times. */
function key(fill: number): Uint8Array {
    const bytes = new Uint8Array(33).fill(fill);
    bytes[0] = 0x05;
    return bytes;
}

/** An identity as the core hands it out, holding `key(fill)`. */
function identity(fill: number) {
    return { public_bytes: () => key(fill) } as never;
}

const SENDER = identity(0x21);
const SENDER_KEY = key(0x21);

function signedFrame(): Uint8Array {
    return signGroupFrame(SENDER, GROUP_ID, CIPHERTEXT);
}

beforeEach(() => {
    core.sign_group_frame.mockClear();
    core.verify_group_frame.mockClear();
});

describe('signGroupFrame', () => {
    test('should_build_a_frame_naming_the_group_the_signing_device_and_the_ciphertext', () => {
        const frame = decodeGroupFrame(signedFrame());

        expect(frame).toMatchObject({ groupId: GROUP_ID, senderKey: SENDER_KEY, ciphertext: CIPHERTEXT });
    });

    test('should_sign_the_16_group_id_bytes_and_the_ciphertext_as_the_given_identity', () => {
        signedFrame();

        expect(core.sign_group_frame).toHaveBeenCalledWith(SENDER, groupIdToBytes(GROUP_ID), CIPHERTEXT);
    });

    test('should_carry_the_signature_the_core_returned', () => {
        const frame = decodeGroupFrame(signedFrame());

        expect(frame?.signature).toEqual(core.sign_group_frame.mock.results[0].value);
    });

    test('should_refuse_a_malformed_group_id', () => {
        expect(() => signGroupFrame(SENDER, 'not-a-group-id', CIPHERTEXT)).toThrow('invalid group id');
    });

    test('should_refuse_an_empty_ciphertext', () => {
        expect(() => signGroupFrame(SENDER, GROUP_ID, new Uint8Array(0))).toThrow('invalid group frame');
    });
});

describe('openGroupFrame', () => {
    test('should_open_a_frame_signed_by_the_device_it_names', () => {
        expect(openGroupFrame(signedFrame())).toMatchObject({
            groupId: GROUP_ID,
            senderKey: SENDER_KEY,
            ciphertext: CIPHERTEXT,
        });
    });

    test('should_reject_a_bare_group_ciphertext_without_asking_the_core', () => {
        expect(openGroupFrame(new Uint8Array(200).fill(0x33))).toBeNull();
        expect(core.verify_group_frame).not.toHaveBeenCalled();
    });

    test('should_reject_empty_input', () => {
        expect(openGroupFrame(new Uint8Array(0))).toBeNull();
    });

    test('should_reject_a_frame_whose_signature_was_changed', () => {
        const bytes = signedFrame();
        bytes[51] ^= 0x01;

        expect(openGroupFrame(bytes)).toBeNull();
    });

    test('should_reject_a_frame_whose_ciphertext_was_changed_after_signing', () => {
        const bytes = signedFrame();
        bytes[bytes.length - 1] ^= 0x01;

        expect(openGroupFrame(bytes)).toBeNull();
    });

    test('should_reject_a_frame_moved_to_another_group', () => {
        const bytes = signedFrame();
        bytes.set(groupIdToBytes(OTHER_GROUP_ID), 2);

        expect(openGroupFrame(bytes)).toBeNull();
    });

    test('should_reject_a_frame_relabelled_with_another_sender', () => {
        const bytes = signedFrame();
        bytes.set(key(0x22), 18);

        expect(openGroupFrame(bytes)).toBeNull();
    });
});

describe('findFrameSender', () => {
    const alice = { recipientId: 'alice', publicBytes: key(0x31) };
    const bob = { recipientId: 'bob', publicBytes: key(0x41) };
    const noLists = new Map();

    test('should_find_the_member_whose_primary_device_sent_the_frame', () => {
        expect(findFrameSender(key(0x41), [alice, bob], noLists)).toBe(bob);
    });

    test('should_find_the_member_whose_verified_device_list_holds_the_key', () => {
        const lists = new Map([['alice', { version: 2, devices: [{ deviceId: 1, identityKey: key(0x32) }] }]]);

        expect(findFrameSender(key(0x32), [alice, bob], lists)).toBe(alice);
    });

    test('should_find_no_one_for_a_key_no_member_holds', () => {
        expect(findFrameSender(key(0x51), [alice, bob], noLists)).toBeNull();
    });

    test('should_find_no_one_when_the_group_has_no_members', () => {
        expect(findFrameSender(key(0x31), [], noLists)).toBeNull();
    });

    test('should_ignore_the_device_list_of_an_account_that_is_not_a_member', () => {
        const lists = new Map([['carol', { version: 1, devices: [{ deviceId: 1, identityKey: key(0x51) }] }]]);

        expect(findFrameSender(key(0x51), [alice, bob], lists)).toBeNull();
    });

    test('should_find_no_one_when_a_member_list_names_no_devices', () => {
        const lists = new Map([['alice', { version: 1, devices: [] }]]);

        expect(findFrameSender(key(0x32), [alice, bob], lists)).toBeNull();
    });

    test('should_keep_a_primary_device_with_its_owner_when_another_member_lists_it', () => {
        const lists = new Map([['bob', { version: 1, devices: [{ deviceId: 1, identityKey: key(0x31) }] }]]);

        expect(findFrameSender(key(0x31), [alice, bob], lists)).toBe(alice);
    });

    test('should_find_no_one_when_two_members_list_the_same_linked_device', () => {
        const lists = new Map([
            ['alice', { version: 1, devices: [{ deviceId: 1, identityKey: key(0x32) }] }],
            ['bob', { version: 1, devices: [{ deviceId: 1, identityKey: key(0x32) }] }],
        ]);

        expect(findFrameSender(key(0x32), [alice, bob], lists)).toBeNull();
    });

    test('should_find_no_one_for_a_key_that_is_only_the_start_of_a_member_key', () => {
        expect(findFrameSender(key(0x31).subarray(0, 32), [alice, bob], noLists)).toBeNull();
    });

    test('should_find_no_one_for_a_key_that_only_starts_with_a_member_key', () => {
        expect(findFrameSender(Uint8Array.from([...key(0x31), 0x00]), [alice, bob], noLists)).toBeNull();
    });
});

describe('readGroupPayload', () => {
    const frame: GroupFrame = {
        groupId: GROUP_ID,
        senderKey: SENDER_KEY,
        signature: new Uint8Array(64),
        ciphertext: CIPHERTEXT,
    };

    function payload(change: { groupId?: string; senderKey?: Uint8Array } = {}): Uint8Array {
        return encodeGroupPayload({
            groupId: GROUP_ID,
            senderKey: SENDER_KEY,
            messageId: MESSAGE_ID,
            revision: 1,
            sentAt: 1_800_000_000_000,
            text: 'hello group',
            ...change,
        });
    }

    test('should_read_a_payload_that_names_the_frame_sender_and_group', () => {
        expect(readGroupPayload(frame, payload())).toMatchObject({ messageId: MESSAGE_ID, text: 'hello group' });
    });

    test('should_reject_a_payload_written_by_another_device_than_the_one_that_signed', () => {
        expect(readGroupPayload(frame, payload({ senderKey: key(0x22) }))).toBeNull();
    });

    test('should_reject_a_payload_written_for_another_group', () => {
        expect(readGroupPayload(frame, payload({ groupId: OTHER_GROUP_ID }))).toBeNull();
    });

    test('should_reject_bare_text_from_a_build_without_the_payload', () => {
        expect(readGroupPayload(frame, new TextEncoder().encode('hello group'))).toBeNull();
    });

    test('should_reject_an_empty_plaintext', () => {
        expect(readGroupPayload(frame, new Uint8Array(0))).toBeNull();
    });
});
