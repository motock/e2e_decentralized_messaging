/** @vitest-environment jsdom */
//
// SEAL-7 — a sealed 1:1 envelope must not travel on the socket that proved the
// user's mailbox ownership. The pickup socket authenticates the own mailbox, so
// a `send_envelope` or `lookup_prekey` on that same socket would let the relay
// link the send to the authenticated identity. The default wiring in
// Conversation therefore uses a second RelayTransport, which never authenticates,
// for those two non-owner ops.
//
// These tests drive the REAL default wiring (no `transport` prop) through a fake
// relay that records the frames each socket sent, so the socket that carried an
// op can be told apart from the one that authenticated.

import '@testing-library/jest-dom';
import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';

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

function b64(bytes: Uint8Array): string {
    let s = '';
    for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
    return btoa(s);
}

/** A difficulty-0 challenge so the PoW solver succeeds on its first candidate. */
function trivialChallenge(): string {
    const context = new TextEncoder().encode('ws-relay-v1');
    const wire = new Uint8Array(2 + context.length + 16 + 4);
    wire[0] = 0;
    wire[1] = context.length;
    wire.set(context, 2);
    return b64(wire);
}

/** The peer's published prekey bundle, served by the fake relay's lookup_prekey. */
let peerBundle: Uint8Array;
/** The sender's own identity and the receiver session that feeds the pickup loop. */
let alice: ReturnType<typeof toIdentity>;
let receiverSession: ReturnType<typeof create_receiver_session>;

/**
 * Fake relay socket. Each instance records only the frames IT sent, so a test
 * can tell the pickup socket (which authenticates) from the send socket.
 */
class AnonymousSendTestWebSocket {
    static instances: AnonymousSendTestWebSocket[] = [];

    // The transport compares `this.ws.readyState === WebSocket.OPEN`.
    static OPEN = 1;

    readyState = 1;
    sent: any[] = [];
    onopen: (() => void) | null = null;
    onmessage: ((ev: { data: string }) => void) | null = null;
    onerror: (() => void) | null = null;
    onclose: (() => void) | null = null;

    constructor(public url: string) {
        AnonymousSendTestWebSocket.instances.push(this);
        queueMicrotask(() => this.onopen?.());
    }

    send(data: string) {
        const req = JSON.parse(data);
        this.sent.push(req);
        let resp: any;
        if (req.op === 'challenge') {
            resp = { ok: true, challenge: trivialChallenge(), challenge_id: 'cid' };
        } else if (req.op === 'lookup_prekey') {
            resp = { ok: true, bundle: b64(peerBundle) };
        } else if (req.op === 'pickup_envelope') {
            resp = { ok: false, error: 'NotFound' };
        } else {
            resp = { ok: true };
        }
        queueMicrotask(() => this.onmessage?.({ data: JSON.stringify(resp) }));
    }

    close() {}
}

/** The fake socket whose own frames include one with `op`, or undefined. */
function socketThatSent(op: string): AnonymousSendTestWebSocket | undefined {
    return AnonymousSendTestWebSocket.instances.find((ws) => ws.sent.some((f) => f.op === op));
}

function opsSentBy(ws: AnonymousSendTestWebSocket): string[] {
    return ws.sent.map((f) => f.op);
}

/** Waits until the receive loop has polled, so the pickup socket is known. */
async function waitForPickup(): Promise<void> {
    await waitFor(() => expect(socketThatSent('pickup_envelope')).toBeDefined());
}

/** Sends `body` to `bob` through the composer and waits for the send to finish. */
async function sendMessage(body: string): Promise<void> {
    fireEvent.change(screen.getByLabelText(/recipient id/i), { target: { value: 'bob' } });
    fireEvent.change(screen.getByPlaceholderText(/type a message/i), { target: { value: body } });
    fireEvent.click(screen.getByRole('button', { name: /send/i }));
    // The composer is cleared only after sendEnvelope resolves.
    await waitFor(() => expect(screen.getByPlaceholderText(/type a message/i)).toHaveValue(''));
}

beforeEach(() => {
    mockStoredMessages = null;
    peerBundle = publish_bundle_bytes(create_receiver_session(generate_identity()));
    alice = toIdentity(generate_identity());
    receiverSession = create_receiver_session(alice.handle);
    AnonymousSendTestWebSocket.instances = [];
    vi.stubGlobal('WebSocket', AnonymousSendTestWebSocket);
});

afterEach(() => {
    vi.unstubAllGlobals();
});

describe('Conversation sends and looks up prekeys on an unauthenticated socket', () => {
    test('sends the envelope on a socket that never authenticated', async () => {
        render(<Conversation identity={alice} receiverSession={receiverSession} />);
        await waitForPickup();

        await sendMessage('hello bob');

        const sendSocket = socketThatSent('send_envelope');
        expect(sendSocket).toBeDefined();
        expect(opsSentBy(sendSocket!)).not.toContain('authenticate');
    });

    test('looks up the peer prekey on a socket that never authenticated', async () => {
        render(<Conversation identity={alice} receiverSession={receiverSession} />);
        await waitForPickup();

        await sendMessage('hello bob');

        const lookupSocket = socketThatSent('lookup_prekey');
        expect(lookupSocket).toBeDefined();
        expect(opsSentBy(lookupSocket!)).not.toContain('authenticate');
    });

    test('still authenticates the own mailbox before pickup', async () => {
        render(<Conversation identity={alice} receiverSession={receiverSession} />);
        await waitForPickup();

        const pickupSocket = socketThatSent('pickup_envelope');
        const ops = opsSentBy(pickupSocket!);
        expect(ops).toContain('authenticate');
        expect(ops.indexOf('authenticate')).toBeLessThan(ops.indexOf('pickup_envelope'));
    });

    test('the pickup socket never carries send_envelope or lookup_prekey', async () => {
        render(<Conversation identity={alice} receiverSession={receiverSession} />);
        await waitForPickup();

        await sendMessage('hello bob');

        const authSocket = socketThatSent('authenticate');
        expect(authSocket).toBeDefined();
        expect(opsSentBy(authSocket!)).not.toContain('send_envelope');
        expect(opsSentBy(authSocket!)).not.toContain('lookup_prekey');
    });

    test('an injected transport is used for everything', async () => {
        const transport = {
            lookupPrekey: vi.fn().mockResolvedValue(peerBundle),
            sendEnvelope: vi.fn().mockResolvedValue(undefined),
            pickupEnvelope: vi.fn().mockRejectedValue(new Error('NotFound')),
        };

        render(<Conversation identity={alice} transport={transport} />);

        await sendMessage('hello bob');

        expect(transport.lookupPrekey).toHaveBeenCalledWith('bob');
        expect(transport.sendEnvelope).toHaveBeenCalledTimes(1);
        expect(AnonymousSendTestWebSocket.instances).toHaveLength(0);
    });
});
