// @vitest-environment jsdom
//
// A linked device whose mailbox the relay refuses is told so on screen.
//
// The relay serves an `account:device` mailbox only while the account's signed
// device list names that device, so `Unauthorized` on that mailbox is how a
// revoked device finds out. Before this, the only trace was a console warning
// on every poll; that warning is kept. The WASM module, storage and transport are mocked: this suite
// asserts what the receive loop shows, not crypto.

import '@testing-library/jest-dom';
import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest';
import { act, render, screen, waitFor } from '@testing-library/react';

// ── WASM mock ───────────────────────────────────────────────────────────────
// Only the surface App/Conversation touch at import time and on the receive
// path is needed: the loop is driven to a NotFound poll, so no crypto runs.
vi.mock('../../../core/bindings/wasm/pkg/index.js', () => {
    class FanoutDeviceInput {
        constructor(
            public deviceId: number,
            public identityKey: Uint8Array,
            public bundleBytes: Uint8Array,
        ) {}
    }
    class SessionHandle {}
    class IdentityHandle {
        constructor(private priv: Uint8Array) {}
        public_bytes() {
            const pub = new Uint8Array(33);
            pub[0] = 5;
            for (let i = 0; i < 32; i++) pub[i + 1] = this.priv[i] ^ 0x5a;
            return pub;
        }
        private_bytes() {
            return this.priv.slice();
        }
    }
    return {
        FanoutDeviceInput,
        SessionHandle,
        IdentityHandle,
        generate_identity: () => new IdentityHandle(new Uint8Array(32).fill(7)),
        identity_from_bytes: (bytes: Uint8Array) => new IdentityHandle(bytes.slice()),
        generate_prekey_bundle: () => new Uint8Array([1, 2, 3]),
        create_receiver_session: () => ({ _mock: 'receiver-session' }),
        publish_bundle_bytes: () => new Uint8Array([1, 2, 3]),
        bundle_identity_key_bytes: () => new Uint8Array(33),
        derive_safety_number: () => '00000 00000',
        establish_session_from_bundle: () => ({ _mock: 'sender-session' }),
        encrypt_message: () => new Uint8Array([9]),
        encrypt_message_sealed: () => new Uint8Array([9]),
        decrypt_message: () => new Uint8Array([1]),
        decrypt_message_sealed: () => new Uint8Array([1]),
        fanout_establish: () => ({ _mock: 'fanout' }),
        fanout_encrypt: () => [],
        fanout_encrypt_sealed: () => [],
        fanout_remove_device: () => ({ _mock: 'fanout' }),
    };
});
vi.mock('../src/wasm_init', () => ({ ensureWasmInit: async () => {} }));

// ── Storage mock ────────────────────────────────────────────────────────────
// A tiny in-memory store keyed by `${store}/${id}`. The holder is referenced
// only from the class methods (never at factory-evaluation time), so vitest's
// hoisting of this factory above the `const` below is safe.
const storage: { records: Record<string, unknown>; getCalls: [string, string][] } = {
    records: {},
    getCalls: [],
};

vi.mock('../src/storage', () => {
    class MockStorageGate {
        async open() {}
        async get(store: string, id: string) {
            storage.getCalls.push([store, id]);
            return storage.records[`${store}/${id}`] ?? null;
        }
        async put(store: string, id: string, value: unknown) {
            storage.records[`${store}/${id}`] = value;
        }
    }
    return { StorageGate: MockStorageGate };
});

// ── Transport mock ──────────────────────────────────────────────────────────
const holder: any = {};

vi.mock('../src/relay_transport', () => ({
    getRelayWsUrl: () => 'ws://localhost:8000',
    RelayTransport: vi.fn().mockImplementation(function () {
        return {
            publishPrekey: (...a: unknown[]) => holder.publishPrekey(...a),
            connect: (...a: unknown[]) => holder.connect(...a),
            close: () => holder.close(),
            lookupPrekey: (...a: unknown[]) => holder.lookupPrekey(...a),
            sendEnvelope: (...a: unknown[]) => holder.sendEnvelope(...a),
            pickupEnvelope: (...a: unknown[]) => holder.pickupEnvelope(...a),
        };
    }),
}));

vi.mock('../src/storage_key', () => ({
    getStorageKey: () => new Uint8Array(32),
    getStoragePassword: () => 'test-storage-password',
}));

import { Conversation } from '../src/Conversation';

const RECIPIENT_ID = 'alice-account-handle';
const ACCOUNT_HANDLE = 'alice-account-handle';
const NOTICE = /The relay refused this device's mailbox\. This device may have been removed from the account\./;

function makeIdentity() {
    return {
        handle: { public_bytes: () => new Uint8Array(33), private_bytes: () => new Uint8Array(32) },
        publicBytes: new Uint8Array(33),
        recipientId: RECIPIENT_ID,
    } as any;
}

const receiverSession = { _mock: 'receiver-session' } as any;

function rejectWith(message: string) {
    return vi.fn(async () => {
        throw new Error(message);
    });
}

beforeEach(() => {
    storage.records = {};
    storage.getCalls = [];
    holder.pickupEnvelope = rejectWith('NotFound');
});

afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
});

/** Render Conversation and wait for its first (immediate) poll. */
async function renderConversation(props: Record<string, unknown>) {
    render(
        <Conversation
            identity={makeIdentity()}
            receiverSession={receiverSession}
            transport={{
                lookupPrekey: async () => new Uint8Array([1]),
                sendEnvelope: async () => {},
                pickupEnvelope: (...a: unknown[]) => holder.pickupEnvelope(...a),
            }}
            {...props}
        />,
    );
    await waitFor(() => expect(holder.pickupEnvelope).toHaveBeenCalled());
}

describe('Conversation: a refused linked-device mailbox', () => {
    test('should_tell_a_linked_device_its_mailbox_was_refused', async () => {
        holder.pickupEnvelope = rejectWith('Unauthorized');

        await renderConversation({ accountHandle: ACCOUNT_HANDLE, deviceId: 1 });

        const notice = await screen.findByText(NOTICE);
        expect(notice).toHaveAttribute('role', 'alert');
        expect(notice.textContent).toContain('Link it again to keep receiving messages.');
    });

    test('should_not_name_the_account_or_device_in_the_notice', async () => {
        holder.pickupEnvelope = rejectWith('Unauthorized');

        await renderConversation({ accountHandle: ACCOUNT_HANDLE, deviceId: 1 });

        const notice = await screen.findByText(NOTICE);
        expect(notice.textContent).not.toContain(ACCOUNT_HANDLE);
    });

    test('should_still_log_the_refusal_as_a_poll_failure', async () => {
        const warn = vi.spyOn(console, 'warn').mockImplementation(() => {});
        holder.pickupEnvelope = rejectWith('Unauthorized');

        await renderConversation({ accountHandle: ACCOUNT_HANDLE, deviceId: 1 });
        await screen.findByText(NOTICE);

        expect(warn).toHaveBeenCalledWith('pickup_envelope poll failed', { error: 'Unauthorized' });
    });

    test('should_not_show_the_notice_on_the_primary_device', async () => {
        const warn = vi.spyOn(console, 'warn').mockImplementation(() => {});
        holder.pickupEnvelope = rejectWith('Unauthorized');

        await renderConversation({ accountHandle: ACCOUNT_HANDLE, deviceId: 0 });

        await waitFor(() =>
            expect(warn).toHaveBeenCalledWith('pickup_envelope poll failed', { error: 'Unauthorized' }),
        );
        expect(screen.queryByText(NOTICE)).toBeNull();
    });

    test('should_not_show_the_notice_on_an_unlinked_device', async () => {
        const warn = vi.spyOn(console, 'warn').mockImplementation(() => {});
        holder.pickupEnvelope = rejectWith('Unauthorized');

        await renderConversation({});

        await waitFor(() =>
            expect(warn).toHaveBeenCalledWith('pickup_envelope poll failed', { error: 'Unauthorized' }),
        );
        expect(screen.queryByText(NOTICE)).toBeNull();
    });

    test('should_not_show_the_notice_for_an_empty_mailbox', async () => {
        await renderConversation({ accountHandle: ACCOUNT_HANDLE, deviceId: 1 });

        expect(holder.pickupEnvelope).toHaveBeenCalledWith(`${ACCOUNT_HANDLE}:1`);
        expect(screen.queryByText(NOTICE)).toBeNull();
    });

    test('should_not_show_the_notice_for_another_relay_error', async () => {
        const warn = vi.spyOn(console, 'warn').mockImplementation(() => {});
        holder.pickupEnvelope = rejectWith('relay unavailable');

        await renderConversation({ accountHandle: ACCOUNT_HANDLE, deviceId: 1 });

        await waitFor(() =>
            expect(warn).toHaveBeenCalledWith('pickup_envelope poll failed', { error: 'relay unavailable' }),
        );
        expect(screen.queryByText(NOTICE)).toBeNull();
    });

    test('should_clear_the_notice_once_the_mailbox_is_served_again', async () => {
        vi.useFakeTimers({ shouldAdvanceTime: true });
        holder.pickupEnvelope = rejectWith('Unauthorized');
        await renderConversation({ accountHandle: ACCOUNT_HANDLE, deviceId: 1 });
        await screen.findByText(NOTICE);

        holder.pickupEnvelope = rejectWith('NotFound');
        await act(async () => {
            await vi.advanceTimersByTimeAsync(5000);
        });

        await waitFor(() => expect(screen.queryByText(NOTICE)).toBeNull());
    });
});
