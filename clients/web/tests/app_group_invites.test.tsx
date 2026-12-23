/** @vitest-environment jsdom */
//
// Invitations in the app's group view: an invitation the direct conversation
// hands the app is shown above the list of groups, also when it arrives while
// the group view is open, and joining it lists the group, opens it and tells
// the person who invited.
//
// Only external boundaries are replaced (the core, the encrypted store, the
// relay, the storage key) plus the two conversation views, which are
// stand-ins: Conversation records its props, GroupConversation counts how
// often it is built. The list of groups and the invitations are the real ones.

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
    groupMounts: 0,
    sent: [] as { recipientId: string; envelope: Uint8Array; kind: string | undefined }[],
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
    // The second argument is the kind the connection tags what it sends with.
    RelayTransport: vi.fn().mockImplementation(function (_url: string, kind?: string) {
        return {
            publishPrekey: async () => {},
            connect: async () => {},
            close: () => {},
            pickupEnvelope: () => Promise.reject(new Error('NotFound')),
            publishDiscovery: async () => {},
            lookupDiscovery: async () => null,
            lookupPrekey: async (recipientId: string) =>
                Uint8Array.from(atob(recipientId), (char) => char.charCodeAt(0)),
            sendEnvelope: async (recipientId: string, envelope: Uint8Array) => {
                h.sent.push({ recipientId, envelope, kind });
            },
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

// GroupConversation stand-in: counts each time it is built
vi.mock('../src/GroupConversation', () => ({
    GroupConversation: () => {
        React.useEffect(() => {
            h.groupMounts += 1;
        }, []);
        return null;
    },
}));

import App from '../src/App';
import { decodeGroupControl } from '../src/group_control';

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
const SALT = '0f'.repeat(16);
/** The ID the stand-in derivation gives a group CREATOR makes with SALT. */
const GROUP_ID = hex(Uint8Array.from({ length: 16 }, () => 0x0f ^ 0x41));
const INVITE_ID = 'ab'.repeat(16);

const latestProps = () => h.conversationProps[h.conversationProps.length - 1];

/** Render the app and wait until the conversation has an identity. */
async function renderApp() {
    render(<App />);
    await waitFor(() => {
        expect(latestProps()?.identity?.recipientId).toBeTruthy();
    });
    return latestProps().identity.recipientId as string;
}

function openGroupView() {
    fireEvent.click(screen.getByRole('button', { name: 'Group' }));
}

/** Hand the app an invitation to "Book club" from CREATOR, as the direct conversation would. */
function receiveInvite(selfRecipientId: string) {
    act(() =>
        latestProps().onGroupControl(
            {
                type: 'invite',
                groupId: GROUP_ID,
                salt: SALT,
                inviteId: INVITE_ID,
                revision: 1,
                name: 'Book club',
                members: [CREATOR, selfRecipientId],
            },
            CREATOR_KEY,
        ),
    );
}

beforeEach(() => {
    keypairs.length = 0;
    h.storage.records.clear();
    h.conversationProps.length = 0;
    h.groupMounts = 0;
    h.sent.length = 0;
    localStorage.clear();
});

describe('invitations in the group view', () => {
    test('shows an invitation that arrived before the group view was opened', async () => {
        const selfRecipientId = await renderApp();
        receiveInvite(selfRecipientId);
        await waitFor(() => expect(h.storage.records.has('session/group-invites')).toBe(true));

        openGroupView();

        expect(await screen.findByRole('button', { name: 'Join Book club' })).toBeInTheDocument();
    });

    test('shows an invitation that arrives while the group view is open', async () => {
        const selfRecipientId = await renderApp();
        openGroupView();

        receiveInvite(selfRecipientId);

        expect(await screen.findByRole('button', { name: 'Join Book club' })).toBeInTheDocument();
    });

    test('shows no invitations when none is waiting', async () => {
        await renderApp();

        openGroupView();

        await screen.findByRole('navigation', { name: 'Groups' });
        expect(screen.queryByRole('region', { name: 'Group invitations' })).not.toBeInTheDocument();
    });

    test('joining lists the group in the list of groups', async () => {
        const selfRecipientId = await renderApp();
        openGroupView();
        receiveInvite(selfRecipientId);

        fireEvent.click(await screen.findByRole('button', { name: 'Join Book club' }));

        expect(await screen.findByRole('button', { name: 'Open group Book club' })).toHaveAttribute(
            'aria-current',
            'true',
        );
    });

    test('joining rebuilds the group view so it opens the joined group', async () => {
        const selfRecipientId = await renderApp();
        openGroupView();
        receiveInvite(selfRecipientId);
        const join = await screen.findByRole('button', { name: 'Join Book club' });
        const mountsBefore = h.groupMounts;

        fireEvent.click(join);

        await waitFor(() => expect(h.groupMounts).toBe(mountsBefore + 1));
    });

    test('joining sends the person who invited a join for that invitation', async () => {
        const selfRecipientId = await renderApp();
        openGroupView();
        receiveInvite(selfRecipientId);

        fireEvent.click(await screen.findByRole('button', { name: 'Join Book club' }));

        await waitFor(() => expect(h.sent).toHaveLength(1));
        expect(h.sent[0].recipientId).toBe(CREATOR);
        expect(decodeGroupControl(h.sent[0].envelope)).toEqual({ type: 'join', groupId: GROUP_ID, inviteId: INVITE_ID });
    });

    test('the answer goes out as a direct message, where the other person receives answers', async () => {
        const selfRecipientId = await renderApp();
        openGroupView();
        receiveInvite(selfRecipientId);

        fireEvent.click(await screen.findByRole('button', { name: 'Decline Book club' }));

        await waitFor(() => expect(h.sent).toHaveLength(1));
        expect(h.sent[0].kind).toBe('direct');
    });

    test('declining leaves the list of groups empty', async () => {
        const selfRecipientId = await renderApp();
        openGroupView();
        receiveInvite(selfRecipientId);

        fireEvent.click(await screen.findByRole('button', { name: 'Decline Book club' }));

        await waitFor(() => expect(screen.queryByRole('button', { name: 'Join Book club' })).not.toBeInTheDocument());
        expect(screen.getByText('No groups yet. Name one to start.')).toBeInTheDocument();
    });
});
