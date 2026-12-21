/** @vitest-environment jsdom */
//
// RELAY-AUTH-7 — every RelayTransport the shipped web app constructs signs its
// owner-only ops with the persisted identity.
//
// The relay only serves pickup_envelope / publish_prekey / publish_discovery to
// a connection that has authenticated the mailbox. Each test here drives a REAL
// RelayTransport (not mocked) through a fake relay socket and asserts that an
// `authenticate` frame for the mailbox goes out before the owner-only op.
//
// Covered construction sites:
//   * App: the prekey publish (useRelayConnection), the group receive loop, and
//     the discovery transport handed to DeviceLinking (link-key publish).
//   * Conversation: its default direct receive transport, polling either the
//     bare recipient id or a linked device's `account:device` mailbox.

import '@testing-library/jest-dom';
import { render, screen, waitFor, fireEvent } from '@testing-library/react';
import fakeIndexedDB from 'fake-indexeddb';
import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest';

// App.tsx and Conversation read `globalThis.indexedDB` directly.
(globalThis as any).indexedDB = fakeIndexedDB;

// ── WASM mock ───────────────────────────────────────────────────────────────
const keypairs: { priv: Uint8Array; pub: Uint8Array }[] = [];

function makeKeypair() {
    const priv = new Uint8Array(32);
    for (let i = 0; i < 32; i++) priv[i] = Math.floor(Math.random() * 256);
    const pub = new Uint8Array(33);
    pub[0] = 5;
    for (let i = 0; i < 32; i++) pub[i + 1] = priv[i] ^ 0x5a;
    return { priv, pub };
}

vi.mock('../../../core/bindings/wasm/pkg/index.js', () => ({
    generate_identity: () => {
        const kp = makeKeypair();
        keypairs.push(kp);
        return {
            public_bytes: () => kp.pub.slice(),
            private_bytes: () => kp.priv.slice(),
        };
    },
    identity_from_bytes: (bytes: Uint8Array) => {
        const match = keypairs.find((kp) => kp.priv.every((b, i) => b === bytes[i]));
        if (match) {
            return {
                public_bytes: () => match.pub.slice(),
                private_bytes: () => match.priv.slice(),
            };
        }
        const priv = bytes.slice();
        const pub = new Uint8Array(33);
        pub[0] = 5;
        for (let i = 0; i < 32; i++) pub[i + 1] = priv[i] ^ 0x5a;
        return { public_bytes: () => pub, private_bytes: () => priv };
    },
    generate_prekey_bundle: () => new Uint8Array([1, 2, 3, 4, 5]),
    create_receiver_session: () => ({ _mock: 'receiver-session' }),
    publish_bundle_bytes: () => new Uint8Array([1, 2, 3, 4, 5]),
    derive_safety_number: () => '00000 00000',
    sign_relay_auth: () => new Uint8Array(64),
}));
vi.mock('../src/wasm_init', () => ({ ensureWasmInit: async () => {} }));

// ── Component stubs that record the props App hands them ────────────────────
const propsHolder: { group: any[]; deviceLinking: any[] } = { group: [], deviceLinking: [] };

vi.mock('../src/GroupConversation', () => ({
    GroupConversation: (props: any) => {
        propsHolder.group.push(props);
        return null;
    },
}));

vi.mock('../src/DeviceLinking', () => ({
    DeviceLinking: (props: any) => {
        propsHolder.deviceLinking.push(props);
        return null;
    },
}));

// ── Storage key mock ────────────────────────────────────────────────────────
vi.mock('../src/storage_key', () => ({
    getStorageKey: () => new Uint8Array(32),
    getStoragePassword: () => null,
}));

// NOTE: ../src/relay_transport is deliberately NOT mocked — the transports
// under test are the real ones, and the fake socket records what they send.

import App from '../src/App';
import { Conversation } from '../src/Conversation';

// ── Fake relay WebSocket ────────────────────────────────────────────────────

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

/**
 * Fake relay socket. Answers `challenge` with a difficulty-0 wire, answers
 * `authenticate` with ok (or `authenticateError` when set), and answers
 * `pickup_envelope` with NotFound so a poll terminates empty. Records every
 * sent frame across all sockets, in send order.
 */
class RelayAuthTestWebSocket {
    static instances: RelayAuthTestWebSocket[] = [];
    static sent: any[] = [];
    static authenticateError: string | null = null;

    // The transport compares `this.ws.readyState === WebSocket.OPEN`.
    static OPEN = 1;

    readyState = 1;
    onopen: (() => void) | null = null;
    onmessage: ((ev: { data: string }) => void) | null = null;
    onerror: (() => void) | null = null;
    onclose: (() => void) | null = null;

    constructor(public url: string) {
        RelayAuthTestWebSocket.instances.push(this);
        queueMicrotask(() => this.onopen?.());
    }

    send(data: string) {
        const req = JSON.parse(data);
        RelayAuthTestWebSocket.sent.push(req);
        let resp: any;
        if (req.op === 'challenge') {
            resp = { ok: true, challenge: trivialChallenge(), challenge_id: 'cid' };
        } else if (req.op === 'authenticate' && RelayAuthTestWebSocket.authenticateError) {
            resp = { ok: false, error: RelayAuthTestWebSocket.authenticateError };
        } else if (req.op === 'pickup_envelope') {
            resp = { ok: false, error: 'NotFound' };
        } else {
            resp = { ok: true };
        }
        queueMicrotask(() => this.onmessage?.({ data: JSON.stringify(resp) }));
    }

    close() {}
}

/** Index of the first sent frame matching `op` and `recipientId`, or -1. */
function sentIndex(op: string, recipientId: string): number {
    return RelayAuthTestWebSocket.sent.findIndex(
        (r) => r.op === op && r.recipient_id === recipientId,
    );
}

/**
 * Waits until App has authenticated its own mailbox. App's identity loads
 * asynchronously and the transports' signer is null until it does; with no
 * signer a transport sends no `authenticate` frame. So an `authenticate` frame
 * on the wire means the identity is loaded and the signer is live.
 */
async function waitForAppSignerLive(): Promise<void> {
    await waitFor(() => {
        expect(RelayAuthTestWebSocket.sent.some((r) => r.op === 'authenticate')).toBe(true);
    });
}

beforeEach(() => {
    keypairs.length = 0;
    propsHolder.group.length = 0;
    propsHolder.deviceLinking.length = 0;
    RelayAuthTestWebSocket.instances = [];
    RelayAuthTestWebSocket.sent = [];
    RelayAuthTestWebSocket.authenticateError = null;
    (globalThis as any).WebSocket = RelayAuthTestWebSocket;

    const dbs = (fakeIndexedDB as any)._databases;
    if (dbs && typeof dbs.clear === 'function') {
        dbs.clear();
    }
});

afterEach(() => {
    vi.restoreAllMocks();
});

describe('App signs its owner-only relay ops with the persisted identity', () => {
    test('authenticates the bare recipient id before publishing the prekey', async () => {
        render(<App />);

        await waitFor(() => {
            expect(sentIndex('publish_prekey', b64(keypairs[0].pub))).toBeGreaterThanOrEqual(0);
        });

        const recipientId = b64(keypairs[0].pub);
        const authIndex = sentIndex('authenticate', recipientId);
        expect(authIndex).toBeGreaterThanOrEqual(0);
        expect(authIndex).toBeLessThan(sentIndex('publish_prekey', recipientId));
        expect(RelayAuthTestWebSocket.sent[authIndex].owner_key).toBe(b64(keypairs[0].pub));
    });

    test('authenticates the group transport mailbox before picking up', async () => {
        render(<App />);

        await waitFor(() => {
            expect(screen.getByRole('button', { name: 'Group' })).toBeInTheDocument();
        });
        fireEvent.click(screen.getByRole('button', { name: 'Group' }));

        await waitFor(() => {
            expect(propsHolder.group.length).toBeGreaterThan(0);
        });
        const transport = propsHolder.group[propsHolder.group.length - 1].transport;
        await waitForAppSignerLive();

        // The fake answers NotFound, which the transport rejects with; the
        // assertion is on the frames sent, so the rejection is swallowed.
        await transport.pickupEnvelope('X').catch(() => {});

        const authIndex = sentIndex('authenticate', 'X');
        expect(authIndex).toBeGreaterThanOrEqual(0);
        expect(authIndex).toBeLessThan(sentIndex('pickup_envelope', 'X'));
    });

    test('authenticates a link mailbox before the link-key prekey publish', async () => {
        render(<App />);

        await waitFor(() => {
            expect(screen.getByRole('button', { name: 'Link' })).toBeInTheDocument();
        });
        fireEvent.click(screen.getByRole('button', { name: 'Link' }));

        await waitFor(() => {
            expect(propsHolder.deviceLinking.length).toBeGreaterThan(0);
        });
        const transport = propsHolder.deviceLinking[propsHolder.deviceLinking.length - 1].transport;
        await waitForAppSignerLive();

        const linkId = 'link:' + 'ab'.repeat(32);
        await transport.publishPrekey(linkId, new Uint8Array([1, 2, 3]));

        const authIndex = sentIndex('authenticate', linkId);
        expect(authIndex).toBeGreaterThanOrEqual(0);
        expect(authIndex).toBeLessThan(sentIndex('publish_prekey', linkId));
    });
});

describe('Conversation signs its default receive transport', () => {
    const conversationIdentity = {
        handle: {
            public_bytes: () => new Uint8Array(33),
            private_bytes: () => new Uint8Array(32),
        },
        publicBytes: new Uint8Array(33),
        recipientId: 'alice-recipient',
    } as any;

    /** Minimal receiver session: the receive loop only checks it is present. */
    const receiverSession = { _mock: 'receiver-session' } as any;

    test('a linked device authenticates its account:device mailbox before pickup', async () => {
        render(
            <Conversation
                identity={conversationIdentity}
                receiverSession={receiverSession}
                accountHandle="B"
                deviceId={1}
            />,
        );

        await waitFor(() => {
            expect(sentIndex('pickup_envelope', 'B:1')).toBeGreaterThanOrEqual(0);
        });

        const authIndex = sentIndex('authenticate', 'B:1');
        expect(authIndex).toBeGreaterThanOrEqual(0);
        expect(authIndex).toBeLessThan(sentIndex('pickup_envelope', 'B:1'));
    });

    test('the bare recipient id authenticates before pickup without link props', async () => {
        render(<Conversation identity={conversationIdentity} receiverSession={receiverSession} />);

        await waitFor(() => {
            expect(sentIndex('pickup_envelope', 'alice-recipient')).toBeGreaterThanOrEqual(0);
        });

        const authIndex = sentIndex('authenticate', 'alice-recipient');
        expect(authIndex).toBeGreaterThanOrEqual(0);
        expect(authIndex).toBeLessThan(sentIndex('pickup_envelope', 'alice-recipient'));
    });

    test('an Unauthorized authenticate surfaces as a poll failure, not an empty mailbox', async () => {
        RelayAuthTestWebSocket.authenticateError = 'Unauthorized';
        const warn = vi.spyOn(console, 'warn').mockImplementation(() => {});

        render(
            <Conversation
                identity={conversationIdentity}
                receiverSession={receiverSession}
                accountHandle="B"
                deviceId={1}
            />,
        );

        await waitFor(() => {
            expect(warn).toHaveBeenCalledWith('pickup_envelope poll failed', { error: 'Unauthorized' });
        });
    });
});
