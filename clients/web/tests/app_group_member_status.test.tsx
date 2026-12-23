/** @vitest-environment jsdom */
//
// The app tells the open group view when an answer to an invitation has been
// stored, so the view can show the person as joined or declined.
//
// Only external boundaries are replaced (the core, the encrypted store, the
// relay, the storage key) plus the two conversation views, which are
// stand-ins that record their props.

import '@testing-library/jest-dom';
import { render, screen, waitFor, fireEvent, act } from '@testing-library/react';
import fakeIndexedDB from 'fake-indexeddb';
import { describe, test, expect, vi, beforeEach } from 'vitest';

(globalThis as any).indexedDB = fakeIndexedDB;

const h = {
    storage: {
        records: new Map<string, unknown>(),
    },
    conversationProps: [] as any[],
    groupProps: [] as any[],
};

// WASM mock
const keypairs: { priv: Uint8Array; pub: Uint8Array }[] = [];

function makeKeypair() {
    const priv = new Uint8Array(32);
    for (let i = 0; i < 32; i++) priv[i] = Math.floor(Math.random() * 256);
    // The last byte of a real identity key is never above 0x7f, and a stored
    // invitation that names a member with such a key is dropped.
    priv[31] = Math.floor(Math.random() * 128) ^ 0x5a;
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
    derive_group_id: (creatorKey: Uint8Array, salt: Uint8Array) =>
        Uint8Array.from(salt, (byte, i) => byte ^ creatorKey[i + 1]),
    bundle_identity_key_bytes: (bundle: Uint8Array) => bundle.slice(),
    establish_session_from_bundle: () => ({}),
    encrypt_message_sealed: (_session: unknown, plaintext: Uint8Array) => plaintext.slice(),
    IdentityHandle: class {},
}));
vi.mock('../src/wasm_init', () => ({ ensureWasmInit: async () => {} }));
vi.mock('../src/storage_key', () => ({
    getStorageKey: () => new Uint8Array(32),
    getStoragePassword: () => 'test-storage-password',
}));

// StorageGate mock (external boundary: the encrypted store)
vi.mock('../src/storage', async (importOriginal) => {
    const actual = await importOriginal<any>();
    return {
        ...actual,
        StorageGate: class {
            constructor(_opts: unknown) {}
            async open(): Promise<void> {}
            async put(store: string, id: string, value: unknown): Promise<void> {
                h.storage.records.set(`${store}/${id}`, value);
            }
            async get(store: string, id: string): Promise<unknown | null> {
                return h.storage.records.get(`${store}/${id}`) ?? null;
            }
        },
    };
});

// Transport mock
vi.mock('../src/relay_transport', () => ({
    getRelayWsUrl: () => 'ws://localhost:8000',
    RelayTransport: vi.fn().mockImplementation(function () {
        return {
            publishPrekey: async () => {},
            connect: async () => {},
            close: () => {},
            pickupEnvelope: () => Promise.reject(new Error('NotFound')),
            publishDiscovery: async () => {},
            lookupDiscovery: async () => null,
            lookupPrekey: async (recipientId: string) =>
                Uint8Array.from(atob(recipientId), (char) => char.charCodeAt(0)),
            sendEnvelope: async () => {},
        };
    }),
}));

// Conversation stand-in: records its props
vi.mock('../src/Conversation', async (importOriginal) => {
    const actual = await importOriginal<any>();
    return {
        ...actual,
        Conversation: (props: any) => {
            h.conversationProps.push(props);
            return null;
        },
    };
});

// GroupConversation stand-in: records its props
vi.mock('../src/GroupConversation', () => ({
    GroupConversation: (props: any) => {
        h.groupProps.push(props);
        return null;
    },
}));

import App from '../src/App';

/** A 33-byte identity key: the type byte, then `fill` 32 times. */
function key(fill: number): Uint8Array {
    const bytes = new Uint8Array(33).fill(fill);
    bytes[0] = 0x05;
    return bytes;
}

const idOf = (bytes: Uint8Array) => btoa(String.fromCharCode(...bytes));

const BOB_KEY = key(0x52);
const BOB = idOf(BOB_KEY);
const GROUP_ID = 'c'.repeat(32);
const INVITE_ID = 'ab'.repeat(16);

const latestProps = () => h.conversationProps[h.conversationProps.length - 1];
const groupRefreshToken = () => h.groupProps[h.groupProps.length - 1].inviteRefreshToken as number;

/** Render the app with an invitation to BOB on record, and open the group view. */
async function renderGroupViewWithSentInvite() {
    render(<App />);
    await waitFor(() => {
        expect(latestProps()?.identity?.recipientId).toBeTruthy();
    });
    h.storage.records.set('session/group-invites', {
        version: 1,
        pending: [],
        answered: [],
        sent: [{ groupId: GROUP_ID, recipientId: BOB, inviteId: INVITE_ID, status: 'invited' }],
    });
    fireEvent.click(screen.getByRole('button', { name: 'Group' }));
    await waitFor(() => expect(h.groupProps.length).toBeGreaterThan(0));
}

beforeEach(() => {
    keypairs.length = 0;
    h.storage.records.clear();
    h.conversationProps.length = 0;
    h.groupProps.length = 0;
    localStorage.clear();
});

describe('telling the group view about answers', () => {
    test('gives the group view a new refresh value when a join is stored', async () => {
        await renderGroupViewWithSentInvite();
        const before = groupRefreshToken();

        act(() => latestProps().onGroupControl({ type: 'join', groupId: GROUP_ID, inviteId: INVITE_ID }, BOB_KEY));

        await waitFor(() => expect(groupRefreshToken()).toBe(before + 1));
    });

    test('keeps the refresh value when the answer matches no invitation', async () => {
        await renderGroupViewWithSentInvite();
        const before = groupRefreshToken();
        const stored = h.storage.records.get('session/group-invites');

        act(() => latestProps().onGroupControl({ type: 'join', groupId: GROUP_ID, inviteId: 'cd'.repeat(16) }, BOB_KEY));

        await new Promise((resolve) => setTimeout(resolve, 50));
        expect(groupRefreshToken()).toBe(before);
        expect(h.storage.records.get('session/group-invites')).toEqual(stored);
    });
});
