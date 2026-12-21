// @vitest-environment jsdom
//
// SEAL-8: App looks up a PEER's signed device list on a relay transport built
// WITHOUT an auth signer. The discovery transport authenticates the user's own
// mailbox on its socket; sending the peer lookup over it would tell the relay
// who is about to message the peer.
//
// CONTRACT pinned here:
//   * The peer lookup (`lookupDeviceList` for the peer handle) is issued on a
//     transport constructed with no `getAuthSigner`.
//   * No transport built with an auth signer ever looks up the peer.
//   * The peer-lookup transport never publishes anything.
//   * The peer list still reaches Conversation through that transport.
//
// Only the WASM module, the relay transport, the storage key, Conversation and
// DeviceLinking are mocked; the real discovery orchestration runs.

import '@testing-library/jest-dom';
import { describe, test, expect, vi, beforeEach } from 'vitest';
import { render, screen, waitFor, act } from '@testing-library/react';
import fakeIndexedDB from 'fake-indexeddb';

(globalThis as any).indexedDB = fakeIndexedDB;

// ── Shared test state (referenced only from deferred closures) ──────────────
const keypairs: { priv: Uint8Array; pub: Uint8Array }[] = [];
const BUNDLE = new Uint8Array([9, 9, 9]);

/** The fake relay's discovery store, keyed by handle. */
const relay = {
    byHandle: new Map<string, Uint8Array>(),
    /** The blob served for the account's OWN handle (learned after render). */
    ownBlob: null as Uint8Array | null,
    published: [] as { handle: string; blob: Uint8Array }[],
    /** Handles looked up, in call order — lets a test await discovery. */
    lookups: [] as string[],
    /** When set, verification for this expected account throws. */
    throwFor: null as Uint8Array | null,
};

/**
 * Every RelayTransport constructed by App, with the options it was built with
 * and what it looked up / published. Lets a test tie a lookup to the signer
 * (or lack of one) on the socket that carried it.
 */
const built: { options: any; lookups: string[]; published: string[] }[] = [];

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
    sign_device_list: (_priv: Uint8Array, version: number, packed: Uint8Array) => {
        const out = new Uint8Array(1 + packed.length);
        out[0] = version;
        out.set(packed, 1);
        return out;
    },
    verify_device_list: (bytes: Uint8Array, expected: Uint8Array) => {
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
    RelayTransport: vi.fn().mockImplementation(function (_url?: string, _kind?: string, options?: any) {
        const record = { options, lookups: [] as string[], published: [] as string[] };
        built.push(record);
        return {
            publishPrekey: async (handle: string) => {
                record.published.push(handle);
            },
            connect: async () => {},
            close: () => {},
            pickupEnvelope: () => Promise.reject(new Error('NotFound')),
            publishDiscovery: async (handle: string, blob: Uint8Array) => {
                record.published.push(handle);
                relay.published.push({ handle, blob });
                relay.byHandle.set(handle, blob);
            },
            lookupDiscovery: async (handle: string) => {
                record.lookups.push(handle);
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

const lastConv = () => convProps[convProps.length - 1];

async function renderApp() {
    const utils = render(<App />);
    await waitFor(() => expect(screen.getByTitle('Copy your recipient ID')).toBeInTheDocument());
    return utils;
}

beforeEach(async () => {
    keypairs.length = 0;
    convProps.length = 0;
    linkProps.length = 0;
    built.length = 0;
    relay.byHandle.clear();
    relay.published.length = 0;
    relay.ownBlob = null;
    relay.lookups.length = 0;
    relay.throwFor = null;
    const dbs = (fakeIndexedDB as any)._databases;
    if (dbs && typeof dbs.clear === 'function') dbs.clear();
});

describe('App peer device lookup is unauthenticated (SEAL-8)', () => {
    const dev0 = { deviceId: 0, identityKey: new Uint8Array(33).fill(1), bundleBytes: BUNDLE };
    const dev1 = { deviceId: 1, identityKey: new Uint8Array(33).fill(2), bundleBytes: BUNDLE };

    /** Report a peer's real remote identity key, as Conversation does. */
    async function reportPeer(peerId: string, key: Uint8Array): Promise<void> {
        act(() => {
            lastConv().onRemoteIdentityKeyChange(peerId, key);
        });
        // Let the async lookup settle.
        await act(async () => {
            await Promise.resolve();
        });
    }

    /** Renders App with a peer list held on the relay and reports that peer. */
    async function renderWithPeerList(): Promise<void> {
        relay.byHandle.set('peer-handle', signedBlob(2, [dev0, dev1]));

        await renderApp();
        await reportPeer('peer-handle', new Uint8Array(33).fill(7));

        await waitFor(() => expect(lastConv()?.deviceList?.version).toBe(2));
    }

    test('a peer device list is looked up on a transport built without an auth signer', async () => {
        await renderWithPeerList();

        const used = built.filter((t) => t.lookups.includes('peer-handle'));
        expect(used).toHaveLength(1);
        expect(used[0].options?.getAuthSigner).toBeUndefined();
    });

    test('no transport built with an auth signer looks up the peer', async () => {
        await renderWithPeerList();

        expect(
            built.filter((t) => t.options?.getAuthSigner).flatMap((t) => t.lookups),
        ).not.toContain('peer-handle');
    });

    test('the peer lookup transport never publishes', async () => {
        await renderWithPeerList();

        const peerTransport = built.find((t) => t.lookups.includes('peer-handle'));
        expect(peerTransport).toBeDefined();
        expect(peerTransport!.published).toEqual([]);
    });

    test('the peer list still reaches Conversation', async () => {
        await renderWithPeerList();

        expect(lastConv().deviceList.devices.map((d: any) => d.deviceId)).toEqual([0, 1]);
    });
});
