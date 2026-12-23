/** @vitest-environment jsdom */
//
// The app keeps the direct conversation mounted in every view, hidden outside
// Direct, because it is what receives direct mail and a group invitation (or
// the answer to one) arrives as direct mail. What it hands the app is stored:
// an invitation waits for the user, an answer is recorded against the
// invitation this client sent.
//
// Only external boundaries are replaced (the core, the encrypted store, the
// relay, the storage key) plus the two conversation views, which are
// stand-ins: Conversation records its props and counts how often it is built.

import '@testing-library/jest-dom';
import React from 'react';
import { render, screen, waitFor, fireEvent, act } from '@testing-library/react';
import fakeIndexedDB from 'fake-indexeddb';
import { describe, test, expect, vi, beforeEach } from 'vitest';

(globalThis as any).indexedDB = fakeIndexedDB;

const h = {
    storage: {
        records: new Map<string, unknown>(),
    },
    conversationProps: [] as any[],
    conversationMounts: 0,
    failPut: false,
};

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
    derive_group_id: (creatorKey: Uint8Array, salt: Uint8Array) =>
        Uint8Array.from(salt, (byte, i) => byte ^ creatorKey[i + 1]),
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
                if (h.failPut && id === 'group-invites') throw new Error('disk full');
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
        };
    }),
}));

// Conversation stand-in: records props, counts each time it is built
vi.mock('../src/Conversation', async (importOriginal) => {
    const actual = await importOriginal<any>();
    return {
        ...actual,
        Conversation: (props: any) => {
            h.conversationProps.push(props);
            React.useEffect(() => {
                h.conversationMounts += 1;
            }, []);
            return <div data-testid="conversation-stand-in" />;
        },
    };
});
vi.mock('../src/GroupConversation', () => ({ GroupConversation: () => null }));

import App from '../src/App';

/** A 33-byte identity key: the type byte, then `fill` 32 times. */
function key(fill: number): Uint8Array {
    const bytes = new Uint8Array(33).fill(fill);
    bytes[0] = 0x05;
    return bytes;
}

const idOf = (bytes: Uint8Array) => btoa(String.fromCharCode(...bytes));
const hex = (bytes: Uint8Array) => Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join('');

const CREATOR_KEY = key(0x41);
const CREATOR = idOf(CREATOR_KEY);
const BOB_KEY = key(0x52);
const BOB = idOf(BOB_KEY);
const SALT = '0f'.repeat(16);
/** The ID the stand-in derivation gives a group CREATOR makes with SALT. */
const GROUP_ID = hex(Uint8Array.from({ length: 16 }, () => 0x0f ^ 0x41));
const INVITE_ID = 'ab'.repeat(16);

const latestProps = () => h.conversationProps[h.conversationProps.length - 1];
const storedInvites = () => h.storage.records.get('session/group-invites') as any;

/** Render the app and wait until the conversation has an identity. */
async function renderApp() {
    render(<App />);
    await waitFor(() => {
        expect(latestProps()?.identity?.recipientId).toBeTruthy();
    });
    return latestProps().identity.recipientId as string;
}

function openView(name: string) {
    fireEvent.click(screen.getByRole('button', { name }));
}

const inviteFor = (selfRecipientId: string, members = [CREATOR, selfRecipientId]) => ({
    type: 'invite',
    groupId: GROUP_ID,
    salt: SALT,
    inviteId: INVITE_ID,
    revision: 1,
    name: 'Book club',
    members,
});

beforeEach(() => {
    keypairs.length = 0;
    h.storage.records.clear();
    h.conversationProps.length = 0;
    h.conversationMounts = 0;
    localStorage.clear();
});

describe('the direct conversation', () => {
    test('is shown in the Direct view', async () => {
        await renderApp();

        expect(screen.getByTestId('conversation-stand-in')).toBeVisible();
    });

    test('stays mounted but hidden in the Group view', async () => {
        await renderApp();

        openView('Group');

        expect(screen.getByTestId('conversation-stand-in')).not.toBeVisible();
    });

    test('stays mounted but hidden in the Backup view', async () => {
        await renderApp();

        openView('Backup');

        expect(screen.getByTestId('conversation-stand-in')).not.toBeVisible();
    });

    test('is shown again, without being rebuilt, on returning to Direct', async () => {
        await renderApp();
        openView('Group');

        openView('Direct');

        expect(screen.getByTestId('conversation-stand-in')).toBeVisible();
        expect(h.conversationMounts).toBe(1);
    });
});

describe('a group control message the conversation hands the app', () => {
    test('is stored as a waiting invitation when its sender made the group', async () => {
        const selfRecipientId = await renderApp();

        act(() => latestProps().onGroupControl(inviteFor(selfRecipientId), CREATOR_KEY));

        await waitFor(() => expect(storedInvites()?.pending).toHaveLength(1));
        expect(storedInvites().pending[0]).toMatchObject({ groupId: GROUP_ID, name: 'Book club', creatorId: CREATOR });
    });

    test('is stored while another view is open', async () => {
        const selfRecipientId = await renderApp();
        openView('Group');

        act(() => latestProps().onGroupControl(inviteFor(selfRecipientId), CREATOR_KEY));

        await waitFor(() => expect(storedInvites()?.pending).toHaveLength(1));
    });

    test('is not stored when its sender did not make the group', async () => {
        const selfRecipientId = await renderApp();

        act(() => latestProps().onGroupControl(inviteFor(selfRecipientId, [BOB, selfRecipientId]), BOB_KEY));
        act(() => latestProps().onGroupControl(inviteFor(selfRecipientId), CREATOR_KEY));

        await waitFor(() => expect(storedInvites()?.pending).toHaveLength(1));
        expect(storedInvites().pending[0].creatorId).toBe(CREATOR);
    });

    test('marks an invitation this client sent as joined when the invited person joins', async () => {
        h.storage.records.set('session/group-invites', {
            version: 1,
            pending: [],
            answered: [],
            sent: [{ groupId: GROUP_ID, recipientId: BOB, inviteId: INVITE_ID, status: 'invited' }],
        });
        await renderApp();

        act(() => latestProps().onGroupControl({ type: 'join', groupId: GROUP_ID, inviteId: INVITE_ID }, BOB_KEY));

        await waitFor(() => expect(storedInvites().sent[0].status).toBe('joined'));
    });

    test('says so, without the message, when it cannot be stored', async () => {
        const selfRecipientId = await renderApp();
        const warn = vi.spyOn(console, 'warn').mockImplementation(() => {});
        h.failPut = true;

        act(() => latestProps().onGroupControl(inviteFor(selfRecipientId), CREATOR_KEY));

        await waitFor(() =>
            expect(warn).toHaveBeenCalledWith('group: a received control message could not be stored'),
        );
        h.failPut = false;
        warn.mockRestore();
    });
});
