/** @vitest-environment jsdom */
/**
 * The new device's wait for the primary's response.
 *
 * After showing its code, the new device polls the relay for the response the primary sends once a
 * person has carried the code over and continued there. That takes a person far longer than the
 * five seconds `awaitLinkResponse` waits by default, and a wait that is left running after Cancel
 * would pick up (and so delete) the response meant for the next attempt.
 */
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import type { IdentityHandle, SessionHandle } from '../../../core/bindings/wasm/pkg/index.js';
import type { RelayTransport } from '../src/relay_transport';
import type { StorageGate } from '../src/storage';
import type { LinkResponse } from '../src/link_new_device';

vi.mock('../src/link_primary', () => ({
    buildAndPublishLinkedList: vi.fn(),
    sendLinkResponse: vi.fn(),
}));

vi.mock('../src/link_new_device', () => ({
    beginLinkRequest: vi.fn(),
    awaitLinkResponse: vi.fn(),
    verifyLinkResponse: vi.fn(),
}));

import { beginLinkRequest, awaitLinkResponse } from '../src/link_new_device';
import { DeviceLinking } from '../src/DeviceLinking';

const beginMock = vi.mocked(beginLinkRequest);
const awaitMock = vi.mocked(awaitLinkResponse);

const LOCAL_KEY = new Uint8Array(33).fill(0x05);
const QR_PAYLOAD = '05a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f';
const ABORTED_MESSAGE = 'link wait aborted';
const FIVE_MINUTES_MS = 5 * 60 * 1000;
const RELAY_REQUESTS_PER_MINUTE = 60;

const identityHandle = {
    public_bytes: () => LOCAL_KEY,
    private_bytes: () => new Uint8Array(32).fill(0x11),
} as unknown as IdentityHandle;

const transport = {
    publishPrekey: vi.fn(),
    lookupPrekey: vi.fn(),
    sendEnvelope: vi.fn(),
    publishDiscovery: vi.fn(),
    lookupDiscovery: vi.fn(),
} as unknown as RelayTransport;

const storageGate = {
    put: vi.fn().mockResolvedValue(undefined),
    get: vi.fn().mockResolvedValue(null),
} as unknown as StorageGate;

/** Render the screen and show this device's code; resolves once the wait has started. */
async function showCode(): Promise<ReturnType<typeof render>> {
    const view = render(
        <DeviceLinking
            localIdentityKey={LOCAL_KEY}
            transport={transport}
            identityHandle={identityHandle}
            storageGate={storageGate}
            accountHandle="account-handle-fixture"
        />,
    );
    fireEvent.click(await screen.findByText('Show QR code (this device)'));
    await waitFor(() => {
        expect(awaitMock).toHaveBeenCalledTimes(1);
    });
    return view;
}

beforeEach(() => {
    vi.clearAllMocks();
    beginMock.mockResolvedValue({
        qrPayload: QR_PAYLOAD,
        linkKey: 'link-key-fixture',
        receiverSession: { id: 'receiver-session-fixture' } as unknown as SessionHandle,
        bundleBytes: new Uint8Array([0xde, 0xad]),
    });
    // Like the real wait: pending until its signal aborts, then rejected.
    awaitMock.mockImplementation(
        ({ signal }) =>
            new Promise<LinkResponse>((_resolve, reject) => {
                signal?.addEventListener('abort', () => reject(new Error(ABORTED_MESSAGE)));
            }),
    );
});

afterEach(() => {
    cleanup();
});

describe('DeviceLinking: the wait for the primary', () => {
    it('gives a person at least five minutes to use the code on the other device', async () => {
        await showCode();

        const { maxAttempts, delayMs } = awaitMock.mock.calls[0][0];

        expect(maxAttempts! * delayMs!).toBeGreaterThanOrEqual(FIVE_MINUTES_MS);
    });

    it('polls the relay at no more than half its per-minute request limit', async () => {
        await showCode();

        const { delayMs } = awaitMock.mock.calls[0][0];

        expect(60_000 / delayMs!).toBeLessThanOrEqual(RELAY_REQUESTS_PER_MINUTE / 2);
    });

    it('keeps waiting while the code is displayed', async () => {
        await showCode();

        const { signal } = awaitMock.mock.calls[0][0];

        expect(signal!.aborted).toBe(false);
    });

    it('stops waiting when the user cancels', async () => {
        await showCode();
        const { signal } = awaitMock.mock.calls[0][0];

        fireEvent.click(screen.getByText('Cancel'));

        expect(signal!.aborted).toBe(true);
    });

    it('stops waiting when the screen is closed', async () => {
        const view = await showCode();
        const { signal } = awaitMock.mock.calls[0][0];

        view.unmount();

        expect(signal!.aborted).toBe(true);
    });

    it('shows no error for a wait the user cancelled', async () => {
        await showCode();

        fireEvent.click(screen.getByText('Cancel'));

        await screen.findByText('Show QR code (this device)');
        expect(screen.queryByText(ABORTED_MESSAGE, { exact: false })).toBeNull();
    });

    it('starts a fresh wait when the code is shown again after a cancel', async () => {
        await showCode();
        fireEvent.click(screen.getByText('Cancel'));

        fireEvent.click(await screen.findByText('Show QR code (this device)'));
        await waitFor(() => {
            expect(awaitMock).toHaveBeenCalledTimes(2);
        });

        expect(awaitMock.mock.calls[1][0].signal!.aborted).toBe(false);
    });
});
