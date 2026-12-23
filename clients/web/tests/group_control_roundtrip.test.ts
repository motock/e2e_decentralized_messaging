// A group control message through the real core: sent with `sendGroupControl`,
// read with the receiver session of the person it was sent to. Nothing about
// the core is replaced here; only the relay is.

import { beforeAll, describe, expect, test } from 'vitest';
import {
    create_receiver_session,
    decrypt_message_sealed,
    decrypt_message_sealed_with_sender,
    encrypt_message_sealed,
    establish_session_from_bundle,
    generate_identity,
    publish_bundle_bytes,
} from '../../../core/bindings/wasm/pkg/index.js';
import { decodeGroupControl, type GroupControl } from '../src/group_control';
import { sendGroupControl } from '../src/group_control_send';
import { ensureWasmInit } from '../src/wasm_init';

beforeAll(async () => {
    await ensureWasmInit();
});

const JOIN: GroupControl = {
    type: 'join',
    groupId: '00112233445566778899aabbccddeeff',
    inviteId: 'a0a1a2a3a4a5a6a7a8a9aaabacadaeaf',
};

const idOf = (bytes: Uint8Array) => btoa(String.fromCharCode(...bytes));

/** A receiver with a published bundle, and a relay that serves it. */
function receiver() {
    const identity = generate_identity();
    const session = create_receiver_session(identity);
    const bundle = publish_bundle_bytes(session);
    const recipientId = idOf(identity.public_bytes());
    const delivered: Uint8Array[] = [];
    const transport = {
        lookupPrekey: async () => bundle,
        sendEnvelope: async (_recipientId: string, envelope: Uint8Array) => {
            delivered.push(envelope);
        },
    };
    return { identity, session, bundle, recipientId, delivered, transport };
}

describe('a group control message through the real core', () => {
    test('should_arrive_as_the_control_message_that_was_sent', async () => {
        const sender = generate_identity();
        const bob = receiver();

        await sendGroupControl(sender, bob.recipientId, JOIN, bob.transport);

        const message = decrypt_message_sealed_with_sender(bob.session, bob.delivered[0]);
        expect(decodeGroupControl(message.plaintext)).toEqual(JOIN);
    });

    test('should_name_the_device_that_sent_it', async () => {
        const sender = generate_identity();
        const bob = receiver();

        await sendGroupControl(sender, bob.recipientId, JOIN, bob.transport);

        const message = decrypt_message_sealed_with_sender(bob.session, bob.delivered[0]);
        expect(Array.from(message.sender_identity_key)).toEqual(Array.from(sender.public_bytes()));
    });

    test('should_leave_a_conversation_session_with_the_same_person_working', async () => {
        const sender = generate_identity();
        const bob = receiver();
        const conversation = establish_session_from_bundle(sender, bob.bundle);
        decrypt_message_sealed(bob.session, encrypt_message_sealed(conversation, new TextEncoder().encode('before')));

        await sendGroupControl(sender, bob.recipientId, JOIN, bob.transport);
        await sendGroupControl(sender, bob.recipientId, JOIN, bob.transport);
        decrypt_message_sealed_with_sender(bob.session, bob.delivered[0]);
        decrypt_message_sealed_with_sender(bob.session, bob.delivered[1]);

        const after = decrypt_message_sealed(
            bob.session,
            encrypt_message_sealed(conversation, new TextEncoder().encode('after')),
        );
        expect(new TextDecoder().decode(after)).toBe('after');
    });

    test('should_refuse_a_bundle_published_by_someone_else', async () => {
        const sender = generate_identity();
        const bob = receiver();
        const mallory = receiver();

        await expect(
            sendGroupControl(sender, bob.recipientId, JOIN, { ...bob.transport, lookupPrekey: async () => mallory.bundle }),
        ).rejects.toThrow('the relay returned a key that does not belong to this recipient ID');
        expect(bob.delivered).toEqual([]);
    });
});
