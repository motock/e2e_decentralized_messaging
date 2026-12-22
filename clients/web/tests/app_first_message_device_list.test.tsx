// @vitest-environment jsdom
//
// The first message to an account must reach every one of its devices.
//
// Conversation fans a message out only when App has handed it the peer's verified device
// list. App used to fetch that list only after Conversation reported the peer's identity key,
// which happens during the first single-recipient send, so the first message of every page
// load reached the primary device alone. A recipient id is the base64 of the account's
// identity key, so App can fetch and verify the list as soon as a complete id is entered.
//
// Only the WASM module, the relay transport, the storage key, Conversation and
// DeviceLinking are mocked; the real discovery orchestration runs.

import '@testing-library/jest-dom';
import { describe, test, expect, vi, beforeEach } from 'vitest';
import { render, screen, fireEvent, waitFor, act } from '@testing-library/react';
import fakeIndexedDB from 'fake-indexeddb';

(globalThis as any).indexedDB = fakeIndexedDB;

// ── Shared test state (referenced only from deferred closures) ──────────────
const keypairs: { priv: Uint8Array; pub: Uint8Array }[] = [];
const BUNDLE = new Uint8Array([9, 9, 9]);

/** The fake relay's discovery store, keyed by handle. */
const relay = {
    byHandle: new Map<string, Uint8Array>(),
    /**
     * The blob served for the account's OWN handle (the recipient id, which the
     * test only learns after render). Peer handles are always served from
     * `byHandle`, so own-list and peer-list lookups return DISTINCT blobs —
     * sharing one blob is what hid the own-list/recipient-list mix-up.
     */
    ownBlob: null as Uint8Array | null,
    published: [] as { handle: string; blob: Uint8Array }[],
    /** Handles looked up, in call order — lets a test await discovery. */
    lookups: [] as string[],
    /** When set, verification for this expected account throws. */
    throwFor: null as Uint8Array | null,
    /** The account key each verification was asked to check the signature against. */
    verifiedAgainst: [] as Uint8Array[],
};

const convProps: any[] = [];
const linkProps: any[] = [];

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
    return a.length === b.length && a.every((v, i) => v === b[i]);
}

function makeKeypair() {
    const priv = new Uint8Array(32);
    for (let i = 0; i < 32; i++) priv[i] = Math.floor(Math.random() * 256);
    const pub = new Uint8Array(33);
    pub[0] = 5;
    for (let i = 0; i < 32; i++) pub[i + 1] = priv[i] ^ 0x5a;
    return { priv, pub };
}

// ── WASM mock ───────────────────────────────────────────────────────────────
// Test blobs are `[versionByte, ...packedEntries]`; verify_device_list turns
// them into the real `u64_le(version) || packed` shape discovery.ts expects.
vi.mock('../../../core/bindings/wasm/pkg/index.js', () => ({
    generate_identity: () => {
        const kp = makeKeypair();
        keypairs.push(kp);
        return { public_bytes: () => kp.pub.slice(), private_bytes: () => kp.priv.slice() };
    },
    identity_from_bytes: (bytes: Uint8Array) => {
        const match = keypairs.find((kp) => kp.priv.every((b, i) => b === bytes[i]));
        const kp = match ?? makeKeypair();
        return { public_bytes: () => kp.pub.slice(), private_bytes: () => kp.priv.slice() };
    },
    create_receiver_session: () => ({ _mock: 'receiver-session' }),
    publish_bundle_bytes: () => BUNDLE.slice(),
    generate_prekey_bundle: () => BUNDLE.slice(),
    derive_safety_number: () => '00000 00000',
    sign_device_list: (_priv: Uint8Array, version: bigint, packed: Uint8Array) => {
        const out = new Uint8Array(1 + packed.length);
        out[0] = Number(version);
        out.set(packed, 1);
        return out;
    },
    verify_device_list: (bytes: Uint8Array, expected: Uint8Array) => {
        relay.verifiedAgainst.push(expected.slice());
        if (relay.throwFor && bytesEqual(expected, relay.throwFor)) {
            throw new Error('device list: signature verification failed');
        }
        const out = new Uint8Array(8 + bytes.length - 1);
        new DataView(out.buffer).setBigUint64(0, BigInt(bytes[0]), true);
        out.set(bytes.slice(1), 8);
        return out;
    },
    fanout_establish: () => ({}),
    fanout_remove_device: () => {},
    FanoutDeviceInput: class {
        constructor(
            public device_id: number,
            public expected_identity_key_bytes: Uint8Array,
            public bundle_bytes: Uint8Array,
        ) {}
    },
    FanoutHandle: class {},
}));

vi.mock('../src/wasm_init', () => ({ ensureWasmInit: async () => {} }));
vi.mock('../src/storage_key', () => ({
    getStorageKey: () => new Uint8Array(32),
    getStoragePassword: () => 'test-storage-password',
}));

// ── Transport mock ──────────────────────────────────────────────────────────
vi.mock('../src/relay_transport', () => ({
    getRelayWsUrl: () => 'ws://localhost:8000',
    RelayTransport: vi.fn().mockImplementation(function () {
        return {
            publishPrekey: async () => {},
            connect: async () => {},
            close: () => {},
            pickupEnvelope: () => Promise.reject(new Error('NotFound')),
            publishDiscovery: async (handle: string, blob: Uint8Array) => {
                relay.published.push({ handle, blob });
                relay.byHandle.set(handle, blob);
            },
            lookupDiscovery: async (handle: string) => {
                relay.lookups.push(handle);
                return relay.byHandle.has(handle) ? relay.byHandle.get(handle)! : relay.ownBlob;
            },
        };
    }),
}));

// ── Component stubs that record the props App actually passes ───────────────
vi.mock('../src/Conversation', async () => {
    const actual = await vi.importActual<any>('../src/Conversation');
    return {
        ...actual,
        Conversation: (props: any) => {
            convProps.push(props);
            return null;
        },
    };
});
vi.mock('../src/DeviceLinking', () => ({
    DeviceLinking: (props: any) => {
        linkProps.push(props);
        return null;
    },
}));

import App from '../src/App';

// ── Helpers ─────────────────────────────────────────────────────────────────
function pack(entries: { deviceId: number; identityKey: Uint8Array; bundleBytes: Uint8Array }[]) {
    let size = 0;
    for (const e of entries) size += 12 + e.identityKey.length + e.bundleBytes.length;
    const out = new Uint8Array(size);
    const view = new DataView(out.buffer);
    let pos = 0;
    for (const e of entries) {
        view.setUint32(pos, e.deviceId, true); pos += 4;
        view.setUint32(pos, e.identityKey.length, true); pos += 4;
        out.set(e.identityKey, pos); pos += e.identityKey.length;
        view.setUint32(pos, e.bundleBytes.length, true); pos += 4;
        out.set(e.bundleBytes, pos); pos += e.bundleBytes.length;
    }
    return out;
}

function signedBlob(version: number, entries: Parameters<typeof pack>[0]): Uint8Array {
    const packed = pack(entries);
    const out = new Uint8Array(1 + packed.length);
    out[0] = version;
    out.set(packed, 1);
    return out;
}

function decodePacked(packed: Uint8Array) {
    const view = new DataView(packed.buffer, packed.byteOffset, packed.byteLength);
    const entries: { deviceId: number; identityKey: Uint8Array; bundleBytes: Uint8Array }[] = [];
    let pos = 0;
    while (pos < packed.length) {
        const deviceId = view.getUint32(pos, true); pos += 4;
        const idLen = view.getUint32(pos, true); pos += 4;
        const identityKey = packed.slice(pos, pos + idLen); pos += idLen;
        const bLen = view.getUint32(pos, true); pos += 4;
        const bundleBytes = packed.slice(pos, pos + bLen); pos += bLen;
        entries.push({ deviceId, identityKey, bundleBytes });
    }
    return entries;
}

const lastConv = () => convProps[convProps.length - 1];
const lastLink = () => linkProps[linkProps.length - 1];

async function renderApp() {
    const utils = render(<App />);
    await waitFor(() => expect(screen.getByTitle('Copy your recipient ID')).toBeInTheDocument());
    return utils;
}

beforeEach(async () => {
    keypairs.length = 0;
    convProps.length = 0;
    linkProps.length = 0;
    relay.byHandle.clear();
    relay.published.length = 0;
    relay.ownBlob = null;
    relay.lookups.length = 0;
    relay.throwFor = null;
    relay.verifiedAgainst.length = 0;
    const dbs = (fakeIndexedDB as any)._databases;
    if (dbs && typeof dbs.clear === 'function') dbs.clear();
});

describe('App: the device list of a peer whose id has just been entered', () => {
    const PEER_KEY = Uint8Array.from({ length: 33 }, (_, i) => (i === 0 ? 5 : i * 3));
    const PEER_ID = btoa(String.fromCharCode(...PEER_KEY));
    const OTHER_KEY = new Uint8Array(33).fill(7);
    const dev0 = { deviceId: 0, identityKey: PEER_KEY, bundleBytes: BUNDLE };
    const dev1 = { deviceId: 1, identityKey: new Uint8Array(33).fill(2), bundleBytes: BUNDLE };

    /** What Conversation reports when a peer id is entered and nothing has been sent yet. */
    async function enterPeerId(peerId: string): Promise<void> {
        act(() => {
            lastConv().onRemoteIdentityKeyChange(peerId, null);
        });
        await act(async () => {
            await Promise.resolve();
        });
    }

    /** What Conversation reports once a session with the peer exists. */
    async function reportPeerKey(peerId: string, key: Uint8Array): Promise<void> {
        act(() => {
            lastConv().onRemoteIdentityKeyChange(peerId, key);
        });
        await act(async () => {
            await Promise.resolve();
        });
    }

    test('reaches Conversation before any message is sent', async () => {
        relay.byHandle.set(PEER_ID, signedBlob(2, [dev0, dev1]));
        await renderApp();

        await enterPeerId(PEER_ID);

        await waitFor(() => expect(lastConv()?.deviceList?.devices).toHaveLength(2));
    });

    test('is verified against the key the recipient id names', async () => {
        relay.byHandle.set(PEER_ID, signedBlob(2, [dev0, dev1]));
        await renderApp();
        relay.verifiedAgainst.length = 0;

        await enterPeerId(PEER_ID);

        await waitFor(() => expect(relay.verifiedAgainst).toEqual([PEER_KEY]));
    });

    test('is still verified against the id\'s key when a different key is reported', async () => {
        relay.byHandle.set(PEER_ID, signedBlob(2, [dev0, dev1]));
        await renderApp();
        relay.verifiedAgainst.length = 0;

        await reportPeerKey(PEER_ID, OTHER_KEY);

        await waitFor(() => expect(relay.verifiedAgainst).toEqual([PEER_KEY]));
    });

    test('is not applied when its signature does not verify', async () => {
        relay.byHandle.set(PEER_ID, signedBlob(2, [dev0, dev1]));
        relay.throwFor = PEER_KEY;
        await renderApp();

        await enterPeerId(PEER_ID);

        await waitFor(() => expect(relay.lookups).toContain(PEER_ID));
        expect(lastConv().deviceList).toBeUndefined();
    });

    test('stays empty when the relay holds no list for the peer', async () => {
        await renderApp();
        await waitFor(() => expect(relay.published).toHaveLength(1));
        relay.byHandle.clear();

        await enterPeerId(PEER_ID);

        await waitFor(() => expect(relay.lookups).toContain(PEER_ID));
        expect(lastConv().deviceList).toBeUndefined();
    });

    test('is not looked up for text that is not a recipient id', async () => {
        relay.byHandle.set('peer-handle', signedBlob(2, [dev0, dev1]));
        await renderApp();

        await enterPeerId('peer-handle');

        expect(relay.lookups).not.toContain('peer-handle');
    });
});
