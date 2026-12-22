// @vitest-environment jsdom
//
// A device that has just been linked must act as a linked device straight away.
//
// The linking screen saves the link record to storage, and App reads that record only at
// start-up. So App has to take the link from the screen's `onLinked` report: the conversation
// then polls the account mailbox (`accountHandle` + `deviceId`) and the primary-only signing
// props are withdrawn, without a page reload.
//
// Only external boundaries are mocked (WASM, relay transport, storage key, Conversation,
// DeviceLinking); the real App, identity and relay-connection orchestration run.

import '@testing-library/jest-dom';
import { describe, test, expect, vi, beforeEach } from 'vitest';
import { act, render, screen, fireEvent, waitFor } from '@testing-library/react';

const linkProps: any[] = [];
const conversationProps: any[] = [];
const persistedLink = vi.hoisted(() => ({ value: null as unknown }));
const BUNDLE = new Uint8Array([9, 9, 9]);

vi.mock('../../../core/bindings/wasm/pkg/index.js', () => ({
    generate_identity: () => ({
        public_bytes: () => new Uint8Array(33).fill(5),
        private_bytes: () => new Uint8Array(32).fill(1),
    }),
    identity_from_bytes: () => ({
        public_bytes: () => new Uint8Array(33).fill(5),
        private_bytes: () => new Uint8Array(32).fill(1),
    }),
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
    verify_device_list: (bytes: Uint8Array) => {
        const out = new Uint8Array(8 + bytes.length - 1);
        new DataView(out.buffer).setBigUint64(0, BigInt(bytes[0]), true);
        out.set(bytes.slice(1), 8);
        return out;
    },
    fanout_establish: () => ({}),
    fanout_remove_device: () => {},
    FanoutDeviceInput: class {},
    FanoutHandle: class {},
}));

vi.mock('../src/wasm_init', () => ({ ensureWasmInit: async () => {} }));
vi.mock('../src/storage_key', () => ({
    getStorageKey: () => new Uint8Array(32),
    getStoragePassword: () => 'not-a-real-password',
}));
vi.mock('../src/storage', () => ({
    StorageGate: class {
        async open() {}
        async get(store: string, id: string) {
            if (store === 'identity' && id === 'account-device-list') {
                return persistedLink.value;
            }
            return null;
        }
        async put() {}
        async deleteItem() {}
    },
}));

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
            lookupPrekey: async () => new Uint8Array([1]),
        };
    }),
}));

vi.mock('../src/Conversation', async () => {
    const actual = await vi.importActual<any>('../src/Conversation');
    return {
        ...actual,
        Conversation: (props: any) => {
            conversationProps.push(props);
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

const LINK = { accountHandle: 'account-handle', deviceId: 2 };
const lastLink = () => linkProps[linkProps.length - 1];
const lastConversation = () => conversationProps[conversationProps.length - 1];

/** Open the Link view on a device with no saved link record and wait for the primary's props. */
async function openLinkViewAsUnlinkedDevice(): Promise<void> {
    render(<App />);
    await waitFor(() =>
        expect(screen.getByTitle('Copy your recipient ID')).toBeInTheDocument(),
    );
    fireEvent.click(screen.getByRole('button', { name: 'Link' }));
    await waitFor(() => expect(lastLink()?.primaryBundleBytes).toEqual(BUNDLE));
}

function reportLinked(): void {
    act(() => {
        lastLink().onLinked(LINK);
    });
}

beforeEach(() => {
    linkProps.length = 0;
    conversationProps.length = 0;
    persistedLink.value = null;
});

describe('App: a device linked in this session', () => {
    test('gives the conversation the account handle to poll', async () => {
        await openLinkViewAsUnlinkedDevice();

        reportLinked();
        fireEvent.click(screen.getByRole('button', { name: 'Direct' }));

        await waitFor(() => expect(lastConversation().accountHandle).toBe('account-handle'));
    });

    test('gives the conversation its device id', async () => {
        await openLinkViewAsUnlinkedDevice();

        reportLinked();
        fireEvent.click(screen.getByRole('button', { name: 'Direct' }));

        await waitFor(() => expect(lastConversation().deviceId).toBe(2));
    });

    test('withdraws the primary-only bundle from the linking screen', async () => {
        await openLinkViewAsUnlinkedDevice();

        reportLinked();

        await waitFor(() => expect(lastLink().primaryBundleBytes).toBeUndefined());
    });

    test('withdraws the primary-only list-publishing callback', async () => {
        await openLinkViewAsUnlinkedDevice();

        reportLinked();

        await waitFor(() => expect(lastLink().onOwnListPublished).toBeUndefined());
    });

    test('leaves an unlinked device polling its own mailbox', async () => {
        await openLinkViewAsUnlinkedDevice();

        fireEvent.click(screen.getByRole('button', { name: 'Direct' }));

        await waitFor(() => expect(lastConversation()).toBeTruthy());
        expect(lastConversation().accountHandle).toBeUndefined();
    });
});
