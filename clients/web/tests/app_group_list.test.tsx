/** @vitest-environment jsdom */
//
// The list of groups in the app's group view: it is shown above the open
// group, opening or adding a group from it rebuilds the group view (which
// reads the open group from the store as it starts), and it reads the store
// again when the group view says it listed a group itself.
//
// Only external boundaries are replaced (the core, the encrypted store, the
// relay, the storage key) plus GroupConversation itself, which is a stand-in
// that records its props and counts how often it is built: the same seam
// app_group_device_mailbox_wiring.test.tsx uses.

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
    groupProps: [] as any[],
    groupMounts: 0,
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
        };
    }),
}));

// GroupConversation stand-in: records props, counts each time it is built
vi.mock('../src/GroupConversation', () => ({
    GroupConversation: (props: any) => {
        h.groupProps.push(props);
        React.useEffect(() => {
            h.groupMounts += 1;
        }, []);
        return null;
    },
}));

import App from '../src/App';

const ID_A = 'a'.repeat(32);
const ID_B = 'b'.repeat(32);

function seedGroups(activeId: string) {
    h.storage.records.set('session/group-index', {
        version: 1,
        groups: [
            { id: ID_A, name: 'Book club', createdAt: 1 },
            { id: ID_B, name: 'Family', createdAt: 2 },
        ],
        activeId,
    });
}

const storedIndex = () => h.storage.records.get('session/group-index') as { activeId: string; groups: { name: string }[] };

async function renderGroupView() {
    render(<App />);
    await waitFor(() => {
        expect(screen.getByRole('button', { name: 'Group' })).toBeInTheDocument();
    });
    fireEvent.click(screen.getByRole('button', { name: 'Group' }));
    await waitFor(() => {
        expect(h.groupMounts).toBeGreaterThan(0);
    });
}

beforeEach(() => {
    keypairs.length = 0;
    h.storage.records.clear();
    h.groupProps.length = 0;
    h.groupMounts = 0;
    const dbs = (fakeIndexedDB as any)._databases;
    if (dbs && typeof dbs.clear === 'function') dbs.clear();
});

describe('the list of groups in the group view', () => {
    test('should_say_there_are_no_groups_in_a_fresh_profile', async () => {
        await renderGroupView();

        expect(await screen.findByText('No groups yet. Name one to start.')).toBeInTheDocument();
    });

    test('should_list_the_stored_groups', async () => {
        seedGroups(ID_A);

        await renderGroupView();

        expect(await screen.findByRole('button', { name: 'Open group Book club' })).toBeInTheDocument();
        expect(screen.getByRole('button', { name: 'Open group Family' })).toBeInTheDocument();
    });

    test('should_not_show_the_list_outside_the_group_view', async () => {
        seedGroups(ID_A);
        render(<App />);

        await waitFor(() => {
            expect(screen.getByRole('button', { name: 'Group' })).toBeInTheDocument();
        });

        expect(screen.queryByRole('navigation', { name: 'Groups' })).not.toBeInTheDocument();
    });

    test('should_build_the_group_view_once_when_the_view_opens', async () => {
        seedGroups(ID_A);

        await renderGroupView();
        await screen.findByRole('button', { name: 'Open group Family' });

        expect(h.groupMounts).toBe(1);
    });

    test('should_rebuild_the_group_view_after_another_group_is_opened', async () => {
        seedGroups(ID_A);
        await renderGroupView();

        fireEvent.click(await screen.findByRole('button', { name: 'Open group Family' }));

        await waitFor(() => expect(h.groupMounts).toBe(2));
        expect(storedIndex().activeId).toBe(ID_B);
    });

    test('should_rebuild_the_group_view_after_a_group_is_added', async () => {
        seedGroups(ID_A);
        await renderGroupView();
        await screen.findByRole('button', { name: 'Open group Family' });

        fireEvent.change(screen.getByLabelText('Group name'), { target: { value: 'Work' } });
        fireEvent.click(screen.getByRole('button', { name: 'Add group' }));

        await waitFor(() => expect(h.groupMounts).toBe(2));
        expect(storedIndex().groups.map((group) => group.name)).toEqual(['Book club', 'Family', 'Work']);
    });

    test('should_not_rebuild_the_group_view_when_a_name_is_refused', async () => {
        seedGroups(ID_A);
        await renderGroupView();
        await screen.findByRole('button', { name: 'Open group Family' });

        fireEvent.change(screen.getByLabelText('Group name'), { target: { value: '   ' } });
        fireEvent.click(screen.getByRole('button', { name: 'Add group' }));

        await screen.findByRole('alert');
        expect(h.groupMounts).toBe(1);
    });

    test('should_read_the_list_again_without_rebuilding_when_the_group_view_lists_a_group', async () => {
        await renderGroupView();
        await screen.findByText('No groups yet. Name one to start.');
        h.storage.records.set('session/group-index', {
            version: 1,
            groups: [{ id: ID_A, name: 'Group', createdAt: 1 }],
            activeId: ID_A,
        });

        act(() => h.groupProps[h.groupProps.length - 1].onGroupListed());

        expect(await screen.findByRole('button', { name: 'Open group Group' })).toBeInTheDocument();
        expect(h.groupMounts).toBe(1);
    });
});
