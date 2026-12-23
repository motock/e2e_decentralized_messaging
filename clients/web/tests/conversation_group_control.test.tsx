/** @vitest-environment jsdom */
//
// Group control messages in 1:1 mail: the conversation hands a well-formed one
// to its caller with the device that sent it, and never shows one as message
// text. These tests use the real core; only the relay and storage are replaced.

import '@testing-library/jest-dom';
import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, act, fireEvent } from '@testing-library/react';

let mockStoredMessages: unknown = null;

vi.mock('../src/storage', () => {
    class MockStorageGate {
        async open() { return Promise.resolve(); }
        async get(_store: string, _id: string) { return mockStoredMessages; }
        async put(_store: string, _id: string, value: unknown) { mockStoredMessages = value; }
    }
    return { StorageGate: MockStorageGate };
});

import { Conversation } from '../src/Conversation';
import { encodeGroupControl, type GroupControl } from '../src/group_control';
import {
    generate_identity,
    create_receiver_session,
    publish_bundle_bytes,
    establish_session_from_bundle,
    encrypt_message_sealed,
    IdentityHandle,
} from '../../../core/bindings/wasm/pkg/index.js';

const JOIN: GroupControl = {
    type: 'join',
    groupId: '00112233445566778899aabbccddeeff',
    inviteId: 'a0a1a2a3a4a5a6a7a8a9aaabacadaeaf',
};

/** Minimal PersistedIdentity-shaped wrapper around a real wasm IdentityHandle. */
function toIdentity(handle: InstanceType<typeof IdentityHandle>) {
    return {
        handle,
        publicBytes: handle.public_bytes(),
        recipientId: 'test-recipient',
    };
}

/** Bob is the local user; Alice sends to the bundle Bob published. */
function setup() {
    const bobIdentity = generate_identity();
    const bobSession = create_receiver_session(bobIdentity);
    const aliceIdentity = generate_identity();
    const aliceSession = establish_session_from_bundle(aliceIdentity, publish_bundle_bytes(bobSession));
    const sealedFromAlice = (plaintext: Uint8Array) => encrypt_message_sealed(aliceSession, plaintext);
    return { bob: toIdentity(bobIdentity), bobSession, aliceIdentity, sealedFromAlice };
}

/** A transport whose mailbox holds `envelopes`, handed out one per poll. */
function mailbox(envelopes: Uint8Array[]) {
    const queue = [...envelopes];
    return {
        lookupPrekey: vi.fn(),
        sendEnvelope: vi.fn(),
        pickupEnvelope: vi.fn(async () => {
            const next = queue.shift();
            if (next === undefined) throw new Error('NotFound');
            return next;
        }),
    };
}

async function poll(times = 1) {
    await act(async () => {
        await vi.advanceTimersByTimeAsync(5000 * times);
    });
}

beforeEach(() => {
    mockStoredMessages = null;
    vi.useFakeTimers();
});

afterEach(() => {
    vi.useRealTimers();
});

describe('group control messages in 1:1 mail', () => {
    test('should_hand_a_control_message_to_the_caller', async () => {
        const { bob, bobSession, sealedFromAlice } = setup();
        const onGroupControl = vi.fn();
        const transport = mailbox([sealedFromAlice(encodeGroupControl(JOIN))]);

        render(<Conversation identity={bob} transport={transport} receiverSession={bobSession} onGroupControl={onGroupControl} />);
        await poll();

        expect(onGroupControl).toHaveBeenCalledTimes(1);
        expect(onGroupControl.mock.calls[0][0]).toEqual(JOIN);
    });

    test('should_name_the_device_that_sent_the_control_message', async () => {
        const { bob, bobSession, aliceIdentity, sealedFromAlice } = setup();
        const onGroupControl = vi.fn();
        const transport = mailbox([sealedFromAlice(encodeGroupControl(JOIN))]);

        render(<Conversation identity={bob} transport={transport} receiverSession={bobSession} onGroupControl={onGroupControl} />);
        await poll();

        expect(Array.from(onGroupControl.mock.calls[0][1])).toEqual(Array.from(aliceIdentity.public_bytes()));
    });

    test('should_not_show_a_control_message_in_the_thread', async () => {
        const { bob, bobSession, sealedFromAlice } = setup();
        const transport = mailbox([sealedFromAlice(encodeGroupControl(JOIN))]);

        render(<Conversation identity={bob} transport={transport} receiverSession={bobSession} onGroupControl={vi.fn()} />);
        await poll();

        expect(screen.getByText('No messages yet.')).toBeInTheDocument();
    });

    test('should_not_show_a_control_message_when_no_handler_is_supplied', async () => {
        const { bob, bobSession, sealedFromAlice } = setup();
        const transport = mailbox([sealedFromAlice(encodeGroupControl(JOIN))]);

        render(<Conversation identity={bob} transport={transport} receiverSession={bobSession} />);
        await poll();

        expect(screen.getByText('No messages yet.')).toBeInTheDocument();
        expect(screen.queryByRole('alert')).not.toBeInTheDocument();
    });

    test('should_drop_a_malformed_control_message_without_showing_or_handing_it_on', async () => {
        const { bob, bobSession, sealedFromAlice } = setup();
        const onGroupControl = vi.fn();
        // The control marker and version, then a body that is not a control message.
        const malformed = Uint8Array.from([0x00, 0x01, ...new TextEncoder().encode('{"type":"owner"}')]);
        const transport = mailbox([sealedFromAlice(malformed)]);

        render(<Conversation identity={bob} transport={transport} receiverSession={bobSession} onGroupControl={onGroupControl} />);
        await poll();

        expect(onGroupControl).not.toHaveBeenCalled();
        expect(screen.getByText('No messages yet.')).toBeInTheDocument();
    });

    test('should_still_show_a_text_message_that_follows_a_control_message', async () => {
        const { bob, bobSession, sealedFromAlice } = setup();
        const transport = mailbox([
            sealedFromAlice(encodeGroupControl(JOIN)),
            sealedFromAlice(new TextEncoder().encode('text after control')),
        ]);

        render(<Conversation identity={bob} transport={transport} receiverSession={bobSession} onGroupControl={vi.fn()} />);
        await poll(2);

        expect(screen.getByText('text after control')).toBeInTheDocument();
    });

    test('should_not_hand_a_text_message_to_the_control_handler', async () => {
        const { bob, bobSession, sealedFromAlice } = setup();
        const onGroupControl = vi.fn();
        const transport = mailbox([sealedFromAlice(new TextEncoder().encode('just text'))]);

        render(<Conversation identity={bob} transport={transport} receiverSession={bobSession} onGroupControl={onGroupControl} />);
        await poll();

        expect(screen.getByText('just text')).toBeInTheDocument();
        expect(onGroupControl).not.toHaveBeenCalled();
    });

    test('should_refuse_to_send_text_that_could_read_as_a_control_message', async () => {
        const { bob, bobSession } = setup();
        const transport = mailbox([]);

        render(<Conversation identity={bob} transport={transport} receiverSession={bobSession} />);
        fireEvent.change(screen.getByLabelText('Recipient ID'), { target: { value: 'some-peer' } });
        fireEvent.change(screen.getByPlaceholderText('Type a message'), { target: { value: `a${String.fromCharCode(0)}b` } });
        await act(async () => {
            fireEvent.click(screen.getByRole('button', { name: 'Send' }));
        });

        expect(screen.getByText('This message contains text that cannot be sent')).toBeInTheDocument();
        expect(transport.lookupPrekey).not.toHaveBeenCalled();
        expect(transport.sendEnvelope).not.toHaveBeenCalled();
    });
});
