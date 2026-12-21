// Mailbox authentication for RelayTransport (RELAY-AUTH-6).
//
// Owner-only ops (`pickup_envelope`, `publish_prekey`, `publish_discovery`)
// authenticate the recipient mailbox on each WebSocket connection first, and
// `Unauthorized` surfaces as a typed error. The WebSocket is replaced by a
// recording mock that answers each op from `responder`.

import { vi, describe, test, expect, beforeEach } from 'vitest';

// ── Mock WebSocket ──────────────────────────────────────────────────────────

type Responder = (req: any) => unknown;

let responder: Responder;

class RecordingWebSocket {
    static instances: RecordingWebSocket[] = [];
    static OPEN = 1;
    readyState = 0;
    onopen: ((ev: unknown) => void) | null = null;
    onmessage: ((ev: { data: string }) => void) | null = null;
    onerror: ((ev: unknown) => void) | null = null;
    onclose: ((ev: unknown) => void) | null = null;
    sent: any[] = [];

    constructor(readonly url: string) {
        RecordingWebSocket.instances.push(this);
        queueMicrotask(() => this.open());
    }

    send(data: string) {
        const req = JSON.parse(data);
        this.sent.push(req);
        const reply = responder(req);
        queueMicrotask(() => this.onmessage?.({ data: JSON.stringify(reply) }));
    }

    close() {
        this.readyState = 3;
    }

    open() {
        this.readyState = 1;
        this.onopen?.({});
    }

    /** Simulate the relay dropping the connection. */
    drop() {
        this.readyState = 3;
        this.onclose?.({});
    }

    ops(): string[] {
        return this.sent.map(req => req.op);
    }
}

(globalThis as any).WebSocket = RecordingWebSocket;

import {
    RelayTransport,
    RelayError,
    RelayUnauthorizedError,
    type RelayTransportOptions,
} from '../src/relay_transport';
import type { RelayAuthSigner } from '../src/relay_auth';
import { relayAuthSignerFor } from '../src/relay_auth';
import { ensureWasmInit } from '../src/wasm_init';
import { generate_identity } from '../../../core/bindings/wasm/pkg/index.js';

// ── Fixtures ────────────────────────────────────────────────────────────────

const URL = 'ws://relay.test';
const RECIPIENT = 'abc';
const NONCE = Uint8Array.from({ length: 16 }, (_, i) => 0xa0 + i);
const CHALLENGE_ID = bytesToHex(NONCE);
const OWNER_KEY = Uint8Array.from([0x05, 0x11, 0x22, 0x33]);
const SIGNATURE = new Uint8Array(64).fill(0x7e);

function bytesToBase64(bytes: Uint8Array): string {
    let bin = '';
    for (const b of bytes) bin += String.fromCharCode(b);
    return btoa(bin);
}

function bytesToHex(bytes: Uint8Array): string {
    return Array.from(bytes).map(b => b.toString(16).padStart(2, '0')).join('');
}

/** Challenge wire (context_len BE || context || nonce(16) || difficulty BE) at difficulty 0. */
function challengeWire(nonce: Uint8Array): string {
    const context = new TextEncoder().encode('ws-relay-v1');
    const wire = new Uint8Array(2 + context.length + 16 + 4);
    const dv = new DataView(wire.buffer);
    dv.setUint16(0, context.length, false);
    wire.set(context, 2);
    wire.set(nonce, 2 + context.length);
    dv.setUint32(2 + context.length + 16, 0, false);
    return bytesToBase64(wire);
}

/** Relay answers every op successfully unless a test overrides `responder`. */
function relayOk(req: any): unknown {
    switch (req.op) {
        case 'challenge':
            return { ok: true, challenge: challengeWire(NONCE), challenge_id: CHALLENGE_ID };
        case 'pickup_envelope':
            return { ok: true, envelope: bytesToBase64(new Uint8Array([9, 9])) };
        case 'lookup_prekey':
            return { ok: true, bundle: bytesToBase64(new Uint8Array([1])) };
        case 'lookup_discovery':
            return { ok: true, bundle: bytesToBase64(new Uint8Array([2])) };
        default:
            return { ok: true };
    }
}

function fakeSigner() {
    return vi.fn<RelayAuthSigner>(async () => ({ ownerKey: OWNER_KEY, signature: SIGNATURE }));
}

function optionsWith(signer: RelayAuthSigner | null): RelayTransportOptions {
    return { getAuthSigner: () => signer };
}

function newTransport(options?: RelayTransportOptions): RelayTransport {
    return new RelayTransport(URL, undefined, options);
}

/** The most recently created WebSocket mock. */
function currentWs(): RecordingWebSocket {
    const ws = RecordingWebSocket.instances[RecordingWebSocket.instances.length - 1];
    if (!ws) throw new Error('no WebSocket created');
    return ws;
}

beforeEach(() => {
    RecordingWebSocket.instances = [];
    responder = relayOk;
});

// ── authenticate ────────────────────────────────────────────────────────────

describe('RelayTransport.authenticate', () => {
    test('sends an authenticate frame carrying the signer proof', async () => {
        const transport = newTransport(optionsWith(fakeSigner()));

        await transport.authenticate(RECIPIENT);

        expect(currentWs().sent.at(-1)).toEqual({
            op: 'authenticate',
            recipient_id: RECIPIENT,
            challenge_id: CHALLENGE_ID,
            owner_key: bytesToBase64(OWNER_KEY),
            signature: bytesToBase64(SIGNATURE),
        });
    });

    test('requests a challenge before sending authenticate', async () => {
        const transport = newTransport(optionsWith(fakeSigner()));

        await transport.authenticate(RECIPIENT);

        expect(currentWs().ops()).toEqual(['challenge', 'authenticate']);
    });

    test('passes the recipient id and the exact 16 challenge nonce bytes to the signer', async () => {
        const signer = fakeSigner();
        const transport = newTransport(optionsWith(signer));

        await transport.authenticate(RECIPIENT);

        expect(signer).toHaveBeenCalledWith(RECIPIENT, NONCE);
    });

    test('rejects with RelayError when no signer is configured', async () => {
        const transport = newTransport();

        await expect(transport.authenticate(RECIPIENT)).rejects.toThrow(
            new RelayError('relay auth: no signer configured'),
        );
    });

    test('sends no authenticate frame when no signer is configured', async () => {
        const transport = newTransport();

        await transport.authenticate(RECIPIENT).catch(() => undefined);

        expect(RecordingWebSocket.instances).toEqual([]);
    });

    test('rejects with RelayError when the relay answers Unauthorized', async () => {
        responder = req => (req.op === 'authenticate'
            ? { ok: false, error: 'Unauthorized' }
            : relayOk(req));
        const transport = newTransport(optionsWith(fakeSigner()));

        const error = await transport.authenticate(RECIPIENT).catch(e => e);

        expect(error).toBeInstanceOf(RelayUnauthorizedError);
        expect(error).toBeInstanceOf(RelayError);
        expect(error.message).toBe('Unauthorized');
    });
});

// ── Owner-only ops ──────────────────────────────────────────────────────────

describe('RelayTransport owner-only ops', () => {
    test('pickupEnvelope with a signer sends challenge, authenticate, then pickup_envelope', async () => {
        const transport = newTransport(optionsWith(fakeSigner()));

        await transport.pickupEnvelope(RECIPIENT);

        expect(currentWs().ops()).toEqual(['challenge', 'authenticate', 'pickup_envelope']);
    });

    test('a second pickupEnvelope for the same recipient on the same socket does not re-authenticate', async () => {
        const transport = newTransport(optionsWith(fakeSigner()));
        await transport.pickupEnvelope(RECIPIENT);

        await transport.pickupEnvelope(RECIPIENT);

        expect(currentWs().ops()).toEqual([
            'challenge', 'authenticate', 'pickup_envelope', 'pickup_envelope',
        ]);
    });

    test('a different recipient on the same socket authenticates again', async () => {
        const transport = newTransport(optionsWith(fakeSigner()));
        await transport.pickupEnvelope(RECIPIENT);

        await transport.pickupEnvelope('xyz');

        expect(currentWs().ops().slice(3)).toEqual(['challenge', 'authenticate', 'pickup_envelope']);
    });

    test('the next pickupEnvelope after a reconnect authenticates on the new socket', async () => {
        const transport = newTransport(optionsWith(fakeSigner()));
        await transport.pickupEnvelope(RECIPIENT);
        currentWs().drop();

        await transport.pickupEnvelope(RECIPIENT);

        expect(RecordingWebSocket.instances).toHaveLength(2);
        expect(currentWs().ops()).toEqual(['challenge', 'authenticate', 'pickup_envelope']);
    });

    test('publishPrekey sends authenticate before the PoW challenge for the publish', async () => {
        const transport = newTransport(optionsWith(fakeSigner()));

        await transport.publishPrekey(RECIPIENT, new Uint8Array([1, 2]));

        expect(currentWs().ops()).toEqual(['challenge', 'authenticate', 'challenge', 'publish_prekey']);
    });

    test('publishDiscovery sends authenticate before the PoW challenge for the publish', async () => {
        const transport = newTransport(optionsWith(fakeSigner()));

        await transport.publishDiscovery(RECIPIENT, new Uint8Array([3]));

        expect(currentWs().ops()).toEqual(['challenge', 'authenticate', 'challenge', 'publish_discovery']);
    });

    test('pickupEnvelope without options sends only pickup_envelope', async () => {
        const transport = new RelayTransport(URL);

        await transport.pickupEnvelope(RECIPIENT);

        expect(currentWs().ops()).toEqual(['pickup_envelope']);
    });

    test('pickupEnvelope with a provider returning null sends only pickup_envelope', async () => {
        const transport = newTransport(optionsWith(null));

        await transport.pickupEnvelope(RECIPIENT);

        expect(currentWs().ops()).toEqual(['pickup_envelope']);
    });

    test('pickupEnvelope does not send authenticate when the signer throws', async () => {
        const signer = vi.fn<RelayAuthSigner>(async () => {
            throw new Error('signing exploded');
        });
        const transport = newTransport(optionsWith(signer));

        await transport.pickupEnvelope(RECIPIENT).catch(() => undefined);

        expect(currentWs().ops()).not.toContain('authenticate');
    });
});

// ── Non-owner ops never authenticate ────────────────────────────────────────

describe('RelayTransport non-owner ops', () => {
    test.each([
        ['sendEnvelope', (t: RelayTransport) => t.sendEnvelope(RECIPIENT, new Uint8Array([4]))],
        ['lookupPrekey', (t: RelayTransport) => t.lookupPrekey(RECIPIENT)],
        ['lookupDiscovery', (t: RelayTransport) => t.lookupDiscovery(RECIPIENT)],
    ])('%s never sends authenticate, even with a signer', async (_name, op) => {
        const transport = newTransport(optionsWith(fakeSigner()));

        await op(transport);

        expect(currentWs().ops()).not.toContain('authenticate');
    });
});

// ── Failure handling ────────────────────────────────────────────────────────

describe('RelayTransport authentication failures', () => {
    test('a rejected authenticate rejects pickupEnvelope with RelayUnauthorizedError', async () => {
        responder = req => (req.op === 'authenticate'
            ? { ok: false, error: 'Unauthorized' }
            : relayOk(req));
        const transport = newTransport(optionsWith(fakeSigner()));

        const error = await transport.pickupEnvelope(RECIPIENT).catch(e => e);

        expect(error).toBeInstanceOf(RelayUnauthorizedError);
        expect(error).toBeInstanceOf(RelayError);
        expect(error.message).toBe('Unauthorized');
    });

    test('a rejected authenticate sends no pickup_envelope frame', async () => {
        responder = req => (req.op === 'authenticate'
            ? { ok: false, error: 'Unauthorized' }
            : relayOk(req));
        const transport = newTransport(optionsWith(fakeSigner()));

        await transport.pickupEnvelope(RECIPIENT).catch(() => undefined);

        expect(currentWs().ops()).not.toContain('pickup_envelope');
    });

    test('a call after a rejected authenticate authenticates again', async () => {
        let rejectAuth = true;
        responder = req => {
            if (req.op === 'authenticate' && rejectAuth) return { ok: false, error: 'Unauthorized' };
            return relayOk(req);
        };
        const transport = newTransport(optionsWith(fakeSigner()));
        await transport.pickupEnvelope(RECIPIENT).catch(() => undefined);
        rejectAuth = false;

        await transport.pickupEnvelope(RECIPIENT);

        expect(currentWs().ops()).toEqual([
            'challenge', 'authenticate', 'challenge', 'authenticate', 'pickup_envelope',
        ]);
    });

    test('pickup_envelope answered Unauthorized rejects with RelayUnauthorizedError', async () => {
        responder = req => (req.op === 'pickup_envelope'
            ? { ok: false, error: 'Unauthorized' }
            : relayOk(req));
        const transport = newTransport(optionsWith(fakeSigner()));

        const error = await transport.pickupEnvelope(RECIPIENT).catch(e => e);

        expect(error).toBeInstanceOf(RelayUnauthorizedError);
        expect(error.message).toBe('Unauthorized');
    });

    test('a signer that throws rejects with a RelayError carrying no key material', async () => {
        const signer = vi.fn<RelayAuthSigner>(async () => {
            throw new Error(`secret ${bytesToBase64(OWNER_KEY)}`);
        });
        const transport = newTransport(optionsWith(signer));

        const error = await transport.pickupEnvelope(RECIPIENT).catch(e => e);

        expect(error).toBeInstanceOf(RelayError);
        expect(error.message).toBe('relay auth: signing failed');
    });

    test('a signer that throws sends no authenticate frame', async () => {
        const signer = vi.fn<RelayAuthSigner>(async () => {
            throw new Error('signing exploded');
        });
        const transport = newTransport(optionsWith(signer));

        await transport.authenticate(RECIPIENT).catch(() => undefined);

        expect(currentWs().ops()).toEqual(['challenge']);
    });
});

// ── relayAuthSignerFor (real WASM package) ──────────────────────────────────

describe('relayAuthSignerFor', () => {
    test('returns the identity public key and a 64-byte signature', async () => {
        await ensureWasmInit();
        const handle = generate_identity();
        const signer = relayAuthSignerFor(handle);

        const proof = await signer(RECIPIENT, NONCE);

        expect(bytesToHex(proof.ownerKey)).toBe(bytesToHex(handle.public_bytes()));
        expect(proof.signature).toHaveLength(64);
    });

    test('rejects when the nonce is not 16 bytes', async () => {
        await ensureWasmInit();
        const signer = relayAuthSignerFor(generate_identity());

        await expect(signer(RECIPIENT, new Uint8Array(15))).rejects.toBeTruthy();
    });
});
