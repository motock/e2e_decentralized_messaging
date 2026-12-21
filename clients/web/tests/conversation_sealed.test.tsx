/** @vitest-environment jsdom */
//
// SEAL-6: 1:1 envelopes travel in the SEALED format on both send and receive.
//
// The sealed layer wraps the ratchet envelope to the recipient's identity key, so the relay
// cannot read the sender's identity from the wire. These tests use the REAL wasm bindings and
// mock only the transport and storage boundaries, matching conversation_session.test.tsx and
// conversation_receive.test.tsx.

import '@testing-library/jest-dom';
import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent, waitFor, act } from '@testing-library/react';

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
import {
    generate_identity,
    create_receiver_session,
    publish_bundle_bytes,
    establish_session_from_bundle,
    encrypt_message,
    decrypt_message,
    encrypt_message_sealed,
    decrypt_message_sealed,
    IdentityHandle,
} from '../../../core/bindings/wasm/pkg/index.js';

/** Minimal PersistedIdentity-shaped wrapper around a real wasm IdentityHandle. */
function toIdentity(handle: InstanceType<typeof IdentityHandle>) {
    return {
        handle,
        publicBytes: handle.public_bytes(),
        recipientId: 'test-recipient',
    };
}

/** True when `needle` appears as a contiguous run of bytes inside `haystack`. */
function containsWindow(haystack: Uint8Array, needle: Uint8Array): boolean {
    for (let start = 0; start + needle.length <= haystack.length; start++) {
        if (needle.every((byte, i) => haystack[start + i] === byte)) return true;
    }
    return false;
}

const bytes = (text: string) => new TextEncoder().encode(text);

beforeEach(() => {
    mockStoredMessages = null;
});

describe('Conversation sealed send', () => {
    test('sends an envelope the peer opens with decrypt_message_sealed', async () => {
        const alice = toIdentity(generate_identity());
        const bobSession = create_receiver_session(generate_identity());
        const bobBundle = publish_bundle_bytes(bobSession);

        let captured: Uint8Array | null = null;
        const transport = {
            lookupPrekey: vi.fn().mockResolvedValue(bobBundle),
            sendEnvelope: vi.fn().mockImplementation(async (_id: string, envelope: Uint8Array) => {
                captured = envelope;
            }),
            pickupEnvelope: vi.fn().mockRejectedValue(new Error('NotFound')),
        };

        render(<Conversation identity={alice} transport={transport} />);

        fireEvent.change(screen.getByLabelText(/recipient id/i), { target: { value: 'bob' } });
        fireEvent.change(screen.getByPlaceholderText(/type a message/i), {
            target: { value: 'sealed hello' },
        });
        fireEvent.click(screen.getByRole('button', { name: /send/i }));

        await waitFor(() => expect(captured).not.toBeNull());

        const decrypted = decrypt_message_sealed(bobSession, captured!);
        expect(new TextDecoder().decode(decrypted)).toBe('sealed hello');
    });

    test('the sent envelope does not contain the sender public identity key', async () => {
        const alice = toIdentity(generate_identity());
        const bobSession = create_receiver_session(generate_identity());
        const bobBundle = publish_bundle_bytes(bobSession);

        let captured: Uint8Array | null = null;
        const transport = {
            lookupPrekey: vi.fn().mockResolvedValue(bobBundle),
            sendEnvelope: vi.fn().mockImplementation(async (_id: string, envelope: Uint8Array) => {
                captured = envelope;
            }),
            pickupEnvelope: vi.fn().mockRejectedValue(new Error('NotFound')),
        };

        render(<Conversation identity={alice} transport={transport} />);

        fireEvent.change(screen.getByLabelText(/recipient id/i), { target: { value: 'bob' } });
        fireEvent.change(screen.getByPlaceholderText(/type a message/i), {
            target: { value: 'who sent this' },
        });
        fireEvent.click(screen.getByRole('button', { name: /send/i }));

        await waitFor(() => expect(captured).not.toBeNull());

        expect(containsWindow(captured!, alice.publicBytes)).toBe(false);
    });

    test('the sent envelope is rejected by plain decrypt_message', async () => {
        const alice = toIdentity(generate_identity());
        const bobSession = create_receiver_session(generate_identity());
        const bobBundle = publish_bundle_bytes(bobSession);

        let captured: Uint8Array | null = null;
        const transport = {
            lookupPrekey: vi.fn().mockResolvedValue(bobBundle),
            sendEnvelope: vi.fn().mockImplementation(async (_id: string, envelope: Uint8Array) => {
                captured = envelope;
            }),
            pickupEnvelope: vi.fn().mockRejectedValue(new Error('NotFound')),
        };

        render(<Conversation identity={alice} transport={transport} />);

        fireEvent.change(screen.getByLabelText(/recipient id/i), { target: { value: 'bob' } });
        fireEvent.change(screen.getByPlaceholderText(/type a message/i), {
            target: { value: 'sealed only' },
        });
        fireEvent.click(screen.getByRole('button', { name: /send/i }));

        await waitFor(() => expect(captured).not.toBeNull());

        expect(() => decrypt_message(bobSession, captured!)).toThrow();
    });
});

describe('Conversation sealed receive', () => {
    beforeEach(() => {
        vi.useFakeTimers();
    });

    afterEach(() => {
        vi.useRealTimers();
    });

    test('renders a sealed inbound message', async () => {
        const bobIdentity = generate_identity();
        const bobSession = create_receiver_session(bobIdentity);
        const bobBundle = publish_bundle_bytes(bobSession);
        const aliceSession = establish_session_from_bundle(generate_identity(), bobBundle);
        const envelope = encrypt_message_sealed(aliceSession, bytes('sealed inbound'));

        const transport = {
            lookupPrekey: vi.fn(),
            sendEnvelope: vi.fn(),
            pickupEnvelope: vi.fn().mockResolvedValue(envelope),
        };

        render(
            <Conversation
                identity={toIdentity(bobIdentity)}
                transport={transport}
                receiverSession={bobSession}
            />,
        );

        await act(async () => {
            await vi.advanceTimersByTimeAsync(5000);
        });

        expect(screen.getByText('sealed inbound')).toBeInTheDocument();
    });

    test('discards a legacy unsealed inbound envelope with a warning', async () => {
        const bobIdentity = generate_identity();
        const bobSession = create_receiver_session(bobIdentity);
        const bobBundle = publish_bundle_bytes(bobSession);
        const aliceSession = establish_session_from_bundle(generate_identity(), bobBundle);
        const legacyEnvelope = encrypt_message(aliceSession, bytes('legacy inbound'));

        const transport = {
            lookupPrekey: vi.fn(),
            sendEnvelope: vi.fn(),
            pickupEnvelope: vi.fn().mockResolvedValue(legacyEnvelope),
        };

        render(
            <Conversation
                identity={toIdentity(bobIdentity)}
                transport={transport}
                receiverSession={bobSession}
            />,
        );

        await act(async () => {
            await vi.advanceTimersByTimeAsync(5000);
        });

        expect(screen.getByText(/could not be verified/i)).toBeInTheDocument();
        expect(screen.queryByText('legacy inbound')).toBeNull();
    });
});
