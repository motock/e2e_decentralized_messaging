import { beforeEach, describe, expect, test, vi } from 'vitest';

/**
 * The core is replaced by stand-ins: a bundle is its owner's identity key, a
 * session remembers that key, and the sealed envelope is the key followed by
 * the plaintext. The real session is exercised in
 * tests/group_control_roundtrip.test.ts.
 */
const core = vi.hoisted(() => ({
    bundle_identity_key_bytes: vi.fn((bundle: Uint8Array) => {
        if (bundle.length !== 33) throw new Error('MalformedBundle');
        return bundle;
    }),
    establish_session_from_bundle: vi.fn((_identity: unknown, bundle: Uint8Array) => ({ to: bundle })),
    encrypt_message_sealed: vi.fn((session: { to: Uint8Array }, plaintext: Uint8Array) =>
        Uint8Array.from([...session.to, ...plaintext]),
    ),
}));

vi.mock('../../../core/bindings/wasm/pkg/index.js', () => ({
    bundle_identity_key_bytes: core.bundle_identity_key_bytes,
    establish_session_from_bundle: core.establish_session_from_bundle,
    encrypt_message_sealed: core.encrypt_message_sealed,
    IdentityHandle: class {},
}));

import { encodeGroupControl, type GroupControl } from './group_control';
import { sendGroupControl } from './group_control_send';

/** A 33-byte identity key: the type byte, then `fill` 32 times. */
function key(fill: number): Uint8Array {
    const bytes = new Uint8Array(33).fill(fill);
    bytes[0] = 0x05;
    return bytes;
}

const idOf = (bytes: Uint8Array) => btoa(String.fromCharCode(...bytes));

const IDENTITY = { public_bytes: () => key(0x11) } as never;
const RECIPIENT_KEY = key(0x42);
const RECIPIENT = idOf(RECIPIENT_KEY);
const JOIN: GroupControl = {
    type: 'join',
    groupId: '00112233445566778899aabbccddeeff',
    inviteId: 'a0a1a2a3a4a5a6a7a8a9aaabacadaeaf',
};

function makeTransport(bundle: Uint8Array = RECIPIENT_KEY) {
    const sent: Array<{ recipientId: string; envelope: Uint8Array }> = [];
    return {
        sent,
        lookupPrekey: vi.fn(async (_recipientId: string) => bundle),
        sendEnvelope: vi.fn(async (recipientId: string, envelope: Uint8Array) => {
            sent.push({ recipientId, envelope });
        }),
    };
}

beforeEach(() => {
    for (const fn of Object.values(core)) fn.mockClear();
});

describe('sendGroupControl', () => {
    test('should_send_one_envelope_to_the_recipient', async () => {
        const transport = makeTransport();

        await sendGroupControl(IDENTITY, RECIPIENT, JOIN, transport);

        expect(transport.sent.map((entry) => entry.recipientId)).toEqual([RECIPIENT]);
    });

    test('should_encrypt_the_encoded_control_message_in_a_session_from_the_recipient_bundle', async () => {
        const transport = makeTransport();

        await sendGroupControl(IDENTITY, RECIPIENT, JOIN, transport);

        expect(Array.from(transport.sent[0].envelope)).toEqual([...RECIPIENT_KEY, ...encodeGroupControl(JOIN)]);
    });

    test('should_look_up_the_bundle_under_the_recipient_id', async () => {
        const transport = makeTransport();

        await sendGroupControl(IDENTITY, RECIPIENT, JOIN, transport);

        expect(transport.lookupPrekey).toHaveBeenCalledWith(RECIPIENT);
    });

    test('should_open_a_new_session_for_every_message', async () => {
        const transport = makeTransport();

        await sendGroupControl(IDENTITY, RECIPIENT, JOIN, transport);
        await sendGroupControl(IDENTITY, RECIPIENT, JOIN, transport);

        expect(core.establish_session_from_bundle).toHaveBeenCalledTimes(2);
    });

    test('should_refuse_a_bundle_that_carries_another_key_and_send_nothing', async () => {
        const transport = makeTransport(key(0x63));

        await expect(sendGroupControl(IDENTITY, RECIPIENT, JOIN, transport)).rejects.toThrow(
            'the relay returned a key that does not belong to this recipient ID',
        );
        expect(core.establish_session_from_bundle).not.toHaveBeenCalled();
        expect(transport.sendEnvelope).not.toHaveBeenCalled();
    });

    test('should_refuse_a_recipient_that_is_not_a_recipient_id_before_asking_the_relay', async () => {
        const transport = makeTransport();

        await expect(sendGroupControl(IDENTITY, 'alice', JOIN, transport)).rejects.toThrow('not a recipient ID');
        expect(transport.lookupPrekey).not.toHaveBeenCalled();
    });

    test('should_refuse_a_malformed_control_message_before_asking_the_relay', async () => {
        const transport = makeTransport();
        const malformed = { ...JOIN, groupId: 'nope' } as GroupControl;

        await expect(sendGroupControl(IDENTITY, RECIPIENT, malformed, transport)).rejects.toThrow(
            'invalid group control message',
        );
        expect(transport.lookupPrekey).not.toHaveBeenCalled();
    });

    test('should_refuse_a_bundle_the_core_cannot_read_and_send_nothing', async () => {
        const transport = makeTransport(new Uint8Array([1, 2, 3]));

        await expect(sendGroupControl(IDENTITY, RECIPIENT, JOIN, transport)).rejects.toThrow(
            'the recipient has no usable key bundle',
        );
        expect(transport.sendEnvelope).not.toHaveBeenCalled();
    });

    test('should_refuse_when_the_session_cannot_be_opened_and_send_nothing', async () => {
        const transport = makeTransport();
        core.establish_session_from_bundle.mockImplementationOnce(() => {
            throw new Error('PreKey');
        });

        await expect(sendGroupControl(IDENTITY, RECIPIENT, JOIN, transport)).rejects.toThrow(
            'the recipient has no usable key bundle',
        );
        expect(transport.sendEnvelope).not.toHaveBeenCalled();
    });

    test('should_pass_on_a_failed_lookup', async () => {
        const transport = makeTransport();
        transport.lookupPrekey.mockRejectedValueOnce(new Error('NotFound'));

        await expect(sendGroupControl(IDENTITY, RECIPIENT, JOIN, transport)).rejects.toThrow('NotFound');
    });

    test('should_pass_on_a_failed_send', async () => {
        const transport = makeTransport();
        transport.sendEnvelope.mockRejectedValueOnce(new Error('relay unavailable'));

        await expect(sendGroupControl(IDENTITY, RECIPIENT, JOIN, transport)).rejects.toThrow('relay unavailable');
    });
});
