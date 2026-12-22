// @vitest-environment jsdom
//
// The safety number is offered as soon as a complete recipient id is entered.
//
// App used to show the trust panel only once Conversation reported a session's identity
// key, which happens on the first send. Someone who had only received, or who had just
// reloaded the page, was shown no safety number at all. A recipient id is the base64 of the
// account's identity key, so the panel can be shown from the id alone.
//
// Only the WASM module, the relay transport, the storage key, Conversation, DeviceLinking
// and SafetyNumberVerification are mocked; App's own wiring runs.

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

vi.mock('../src/SafetyNumberVerification', () => ({
    SafetyNumberVerification: (props: any) => {
        trustProps.push(props);
        return <div data-testid="trust-panel" />;
    },
}));

import App from '../src/App';

const trustProps: any[] = [];
const PLACEHOLDER = /Enter a recipient ID to see the safety number/;

async function renderApp() {
    const utils = render(<App />);
    await waitFor(() => expect(screen.getByTitle('Copy your recipient ID')).toBeInTheDocument());
    return utils;
}

const lastConv = () => convProps[convProps.length - 1];
const lastTrust = () => trustProps[trustProps.length - 1];

/** What Conversation reports: the typed peer id, and a key once a session exists. */
async function report(peerId: string, key: Uint8Array | null): Promise<void> {
    act(() => {
        lastConv().onRemoteIdentityKeyChange(peerId, key);
    });
    await act(async () => {
        await Promise.resolve();
    });
}

beforeEach(async () => {
    keypairs.length = 0;
    convProps.length = 0;
    linkProps.length = 0;
    trustProps.length = 0;
    relay.byHandle.clear();
    relay.published.length = 0;
    relay.ownBlob = null;
    relay.lookups.length = 0;
    relay.throwFor = null;
    relay.verifiedAgainst.length = 0;
    const dbs = (fakeIndexedDB as any)._databases;
    if (dbs && typeof dbs.clear === 'function') dbs.clear();
});

describe('App: the trust panel for a peer whose id has just been entered', () => {
    const PEER_KEY = Uint8Array.from({ length: 33 }, (_, i) => (i === 0 ? 5 : i * 3));
    const PEER_ID = btoa(String.fromCharCode(...PEER_KEY));
    const SESSION_KEY = new Uint8Array(33).fill(7);

    test('should_show_the_panel_for_the_key_the_id_names_before_any_send', async () => {
        await renderApp();

        await report(PEER_ID, null);

        expect(screen.getByTestId('trust-panel')).toBeInTheDocument();
        expect(Array.from(lastTrust().remoteIdentityKey)).toEqual(Array.from(PEER_KEY));
    });

    test('should_key_the_verified_mark_by_the_peer_id', async () => {
        await renderApp();

        await report(PEER_ID, null);

        expect(lastTrust().conversationId).toBe(PEER_ID);
    });

    test('should_ignore_spaces_around_the_entered_id', async () => {
        await renderApp();

        await report(`  ${PEER_ID} `, null);

        expect(Array.from(lastTrust().remoteIdentityKey)).toEqual(Array.from(PEER_KEY));
        expect(lastTrust().conversationId).toBe(PEER_ID);
    });

    test('should_prefer_the_key_a_session_reports', async () => {
        await renderApp();

        await report(PEER_ID, SESSION_KEY);

        expect(Array.from(lastTrust().remoteIdentityKey)).toEqual(Array.from(SESSION_KEY));
    });

    test('should_hand_the_panel_the_same_key_object_across_renders', async () => {
        await renderApp();
        await report(PEER_ID, null);
        const first = lastTrust().remoteIdentityKey;

        fireEvent.click(screen.getByTitle('Copy your recipient ID'));
        await act(async () => {
            await Promise.resolve();
        });

        expect(lastTrust().remoteIdentityKey).toBe(first);
    });

    test('should_show_the_placeholder_when_no_id_is_entered', async () => {
        await renderApp();

        expect(screen.queryByTestId('trust-panel')).toBeNull();
        expect(screen.getByText(PLACEHOLDER)).toBeInTheDocument();
    });

    test('should_show_the_placeholder_for_text_that_is_not_a_recipient_id', async () => {
        await renderApp();

        await report('alice', null);

        expect(screen.queryByTestId('trust-panel')).toBeNull();
        expect(screen.getByText(PLACEHOLDER)).toBeInTheDocument();
    });

    test('should_show_the_placeholder_for_an_id_one_character_short', async () => {
        await renderApp();

        await report(PEER_ID.slice(0, -1), null);

        expect(screen.queryByTestId('trust-panel')).toBeNull();
    });

    test('should_return_to_the_placeholder_when_the_id_is_cleared', async () => {
        await renderApp();
        await report(PEER_ID, null);

        await report('', null);

        expect(screen.queryByTestId('trust-panel')).toBeNull();
    });
});
