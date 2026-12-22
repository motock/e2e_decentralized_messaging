/** @vitest-environment jsdom */
//
// Changing the relay address in the rail must take effect at once.
//
// The direct conversation view used to read the relay address a single time,
// when it mounted. After "Apply" the status line and the peer lookup moved to
// the new relay while the conversation kept picking up and sending on the old
// one, so the rail said "Relay connected" and no message moved until the page
// was reloaded. Each test drives the REAL App, Conversation and RelayTransport
// through a fake relay socket that records which address every frame went to.

import '@testing-library/jest-dom';
import { render, screen, waitFor, fireEvent } from '@testing-library/react';
import fakeIndexedDB from 'fake-indexeddb';
import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest';

// App.tsx and Conversation read `globalThis.indexedDB` directly.
(globalThis as any).indexedDB = fakeIndexedDB;

// WASM mock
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

// Storage key mock
vi.mock('../src/storage_key', () => ({
    getStorageKey: () => new Uint8Array(32),
    getStoragePassword: () => null,
}));

import App from '../src/App';
import { getRelayWsUrl } from '../src/relay_transport';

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

// The address the app resolves when nothing is stored (the build-time setting,
// else the development fallback). Read from the app, never assumed here.
const DEFAULT_RELAY = getRelayWsUrl();
const OTHER_RELAY = 'ws://relay.example.test:8000';

/**
 * Fake relay socket. Answers `challenge` with a difficulty-0 wire and
 * `pickup_envelope` with NotFound so a poll terminates empty. Records every
 * sent frame together with the address of the socket it went out on.
 */
class RecordingWebSocket {
    static sent: { url: string; op: string }[] = [];
    static OPEN = 1;

    readyState = 1;
    onopen: (() => void) | null = null;
    onmessage: ((ev: { data: string }) => void) | null = null;
    onerror: (() => void) | null = null;
    onclose: (() => void) | null = null;

    constructor(public url: string) {
        queueMicrotask(() => this.onopen?.());
    }

    send(data: string) {
        const req = JSON.parse(data);
        RecordingWebSocket.sent.push({ url: this.url, op: req.op });
        let resp: any;
        if (req.op === 'challenge') {
            resp = { ok: true, challenge: trivialChallenge(), challenge_id: 'cid' };
        } else if (req.op === 'pickup_envelope' || req.op === 'lookup_prekey' || req.op === 'lookup_discovery') {
            resp = { ok: false, error: 'NotFound' };
        } else {
            resp = { ok: true };
        }
        queueMicrotask(() => this.onmessage?.({ data: JSON.stringify(resp) }));
    }

    close() {}
}

// The direct view polls every five seconds. Its first poll after the page loads,
// and after a relay change, finds no receiver session yet (the session follows
// the relay connection), so the first pickup is one interval in.
const FIRST_PICKUP = { timeout: 8000 };
const TEST_TIMEOUT_MS = 20000;

/** How many frames of `op` have gone to the relay at `url`. */
function countSent(op: string, url: string): number {
    return RecordingWebSocket.sent.filter((frame) => frame.op === op && frame.url === url).length;
}

/** Renders App and waits until it has published its keys to the default relay. */
async function renderAppOnDefaultRelay(): Promise<void> {
    render(<App />);
    await waitFor(() => {
        expect(countSent('publish_prekey', DEFAULT_RELAY)).toBeGreaterThan(0);
    });
}

function applyRelayUrl(url: string): void {
    fireEvent.change(screen.getByLabelText('Relay URL'), { target: { value: url } });
    fireEvent.click(screen.getByRole('button', { name: 'Apply' }));
}

beforeEach(() => {
    keypairs.length = 0;
    RecordingWebSocket.sent = [];
    (globalThis as any).WebSocket = RecordingWebSocket;
    localStorage.clear();

    const dbs = (fakeIndexedDB as any)._databases;
    if (dbs && typeof dbs.clear === 'function') {
        dbs.clear();
    }
});

afterEach(() => {
    vi.restoreAllMocks();
    localStorage.clear();
});

describe('applying a new relay address without reloading', () => {
    test('the direct view picks up mail from the new relay', async () => {
        await renderAppOnDefaultRelay();

        applyRelayUrl(OTHER_RELAY);

        await waitFor(() => {
            expect(countSent('pickup_envelope', OTHER_RELAY)).toBeGreaterThan(0);
        }, FIRST_PICKUP);
    }, TEST_TIMEOUT_MS);

    test('the direct view authenticates its mailbox on the new relay before picking up', async () => {
        await renderAppOnDefaultRelay();

        applyRelayUrl(OTHER_RELAY);

        await waitFor(() => {
            expect(countSent('pickup_envelope', OTHER_RELAY)).toBeGreaterThan(0);
        }, FIRST_PICKUP);
        const frames = RecordingWebSocket.sent.filter((frame) => frame.url === OTHER_RELAY);
        const firstPickup = frames.findIndex((frame) => frame.op === 'pickup_envelope');
        const authBeforePickup = frames.slice(0, firstPickup).some((frame) => frame.op === 'authenticate');
        expect(authBeforePickup).toBe(true);
    }, TEST_TIMEOUT_MS);

    test('a message sent after the change looks the recipient up on the new relay', async () => {
        await renderAppOnDefaultRelay();
        applyRelayUrl(OTHER_RELAY);
        await waitFor(() => {
            expect(screen.getByLabelText('Relay URL')).toHaveValue(OTHER_RELAY);
        });
        const beforeOld = countSent('lookup_prekey', DEFAULT_RELAY);

        fireEvent.change(screen.getByPlaceholderText('Recipient ID'), { target: { value: 'peer-recipient' } });
        fireEvent.change(screen.getByPlaceholderText('Type a message'), { target: { value: 'hello' } });
        fireEvent.click(screen.getByRole('button', { name: 'Send' }));

        await waitFor(() => {
            expect(countSent('lookup_prekey', OTHER_RELAY)).toBeGreaterThan(0);
        });
        expect(countSent('lookup_prekey', DEFAULT_RELAY)).toBe(beforeOld);
    }, TEST_TIMEOUT_MS);

    test('resetting the address to empty returns the direct view to the default relay', async () => {
        localStorage.setItem('relayWsUrl', OTHER_RELAY);
        render(<App />);
        await waitFor(() => {
            expect(countSent('publish_prekey', OTHER_RELAY)).toBeGreaterThan(0);
        });

        applyRelayUrl('');

        await waitFor(() => {
            expect(countSent('pickup_envelope', DEFAULT_RELAY)).toBeGreaterThan(0);
        }, FIRST_PICKUP);
    }, TEST_TIMEOUT_MS);

    test('an invalid address is rejected and the direct view stays on the current relay', async () => {
        await renderAppOnDefaultRelay();

        applyRelayUrl('http://relay.example.test:8000');

        expect(await screen.findByRole('alert')).toHaveTextContent('Invalid relay URL');
        expect(RecordingWebSocket.sent.every((frame) => frame.url === DEFAULT_RELAY)).toBe(true);
    }, TEST_TIMEOUT_MS);

    test('applying the address already in use does not interrupt the direct view', async () => {
        await renderAppOnDefaultRelay();
        fireEvent.change(screen.getByPlaceholderText('Recipient ID'), { target: { value: 'peer-recipient' } });

        applyRelayUrl(DEFAULT_RELAY);

        expect(screen.getByPlaceholderText('Recipient ID')).toHaveValue('peer-recipient');
    }, TEST_TIMEOUT_MS);
});
