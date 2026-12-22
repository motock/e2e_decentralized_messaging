// @vitest-environment jsdom
//
// A fanned-out send reports the peer's identity key, so the safety number can be shown.
//
// The single-recipient send reports the key it learns while establishing a session. A send
// that fans out to a verified device list establishes no such session, so without a report of
// its own a conversation that only ever fans out would never show a safety number. The key it
// reports is the one the recipient id names: the key the device list was verified against.
//
// The WASM module, storage and the relay transport are mocked; this suite asserts what
// Conversation reports, not crypto.

import '@testing-library/jest-dom';
import { describe, test, expect, vi, beforeEach } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';

const wasm = vi.hoisted(() => ({ fanoutEstablishError: null as Error | null }));

vi.mock('../../../core/bindings/wasm/pkg/index.js', () => {
    class FanoutDeviceInput {
        constructor(
            public deviceId: number,
            public identityKey: Uint8Array,
            public bundleBytes: Uint8Array,
        ) {}
    }
    class SessionHandle {}
    return {
        FanoutDeviceInput,
        SessionHandle,
        fanout_establish: () => {
            if (wasm.fanoutEstablishError) throw wasm.fanoutEstablishError;
            return { _mock: 'fanout' };
        },
        fanout_encrypt_sealed: () => [{ device_id: 0, envelope: new Uint8Array([9]) }],
    };
});
vi.mock('../src/wasm_init', () => ({ ensureWasmInit: async () => {} }));
vi.mock('../src/storage', () => ({
    StorageGate: class {
        async open() {}
        async get() {
            return null;
        }
        async put() {}
    },
}));
vi.mock('../src/storage_key', () => ({
    getStorageKey: () => new Uint8Array(32),
    getStoragePassword: () => 'test-storage-password',
}));

import { Conversation } from '../src/Conversation';

const PEER_KEY = Uint8Array.from({ length: 33 }, (_, i) => (i === 0 ? 5 : i * 3));
const PEER_ID = btoa(String.fromCharCode(...PEER_KEY));
const BUNDLE = new Uint8Array([1, 2, 3]);
const DEVICE_LIST = {
    version: 2,
    devices: [{ deviceId: 0, identityKey: PEER_KEY, bundleBytes: BUNDLE }],
};

const identity = {
    handle: { public_bytes: () => new Uint8Array(33), private_bytes: () => new Uint8Array(32) },
    publicBytes: new Uint8Array(33),
    recipientId: 'own-recipient-id',
} as any;

const sendEnvelope = vi.fn();
const onRemoteIdentityKeyChange = vi.fn();

/** The non-null keys reported for `peerId`, in order. */
function keysReportedFor(peerId: string): Uint8Array[] {
    return onRemoteIdentityKeyChange.mock.calls
        .filter(([id, key]) => id === peerId && key !== null)
        .map(([, key]) => key);
}

/** Render with a device list held for the peer, then send one message to `peerId`. */
async function sendTo(peerId: string): Promise<void> {
    render(
        <Conversation
            identity={identity}
            receiverSession={{ _mock: 'receiver-session' } as any}
            transport={{
                lookupPrekey: async () => BUNDLE,
                sendEnvelope,
                pickupEnvelope: async () => {
                    throw new Error('NotFound');
                },
            }}
            deviceList={DEVICE_LIST}
            onRemoteIdentityKeyChange={onRemoteIdentityKeyChange}
        />,
    );
    fireEvent.change(screen.getByLabelText('Recipient ID'), { target: { value: peerId } });
    fireEvent.change(screen.getByPlaceholderText('Type a message'), {
        target: { value: 'hello' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Send' }));
    await waitFor(() => expect(screen.queryByText(/^(Sent|Send failed)/)).toBeInTheDocument());
}

beforeEach(() => {
    vi.clearAllMocks();
    wasm.fanoutEstablishError = null;
    sendEnvelope.mockResolvedValue(undefined);
});

describe('Conversation: reporting the peer key after a fanned-out send', () => {
    test('reports the key the recipient id names', async () => {
        await sendTo(PEER_ID);

        expect(keysReportedFor(PEER_ID)).toEqual([PEER_KEY]);
    });

    test('reports no key when the fan-out is rejected', async () => {
        wasm.fanoutEstablishError = new Error('identity key mismatch');

        await sendTo(PEER_ID);

        expect(keysReportedFor(PEER_ID)).toEqual([]);
    });

    test('reports no key when an envelope cannot be delivered', async () => {
        sendEnvelope.mockRejectedValue(new Error('relay unreachable'));

        await sendTo(PEER_ID);

        expect(keysReportedFor(PEER_ID)).toEqual([]);
    });

    test('reports no key for a peer id that is not a recipient id', async () => {
        await sendTo('peer-handle');

        expect(keysReportedFor('peer-handle')).toEqual([]);
    });
});
