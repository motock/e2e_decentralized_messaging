/** @vitest-environment jsdom */
/**
 * The linking screen tells its caller when this device has become a linked device.
 *
 * The link record is saved to storage, which the app otherwise reads only at start-up. Without
 * being told, the app keeps polling the device's old mailbox until the page is reloaded, so a
 * freshly linked device receives none of the account's mail.
 */
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import type { IdentityHandle, SessionHandle } from '../../../core/bindings/wasm/pkg/index.js';
import type { RelayTransport } from '../src/relay_transport';
import type { StorageGate } from '../src/storage';

vi.mock('../src/link_primary', () => ({
    buildAndPublishLinkedList: vi.fn(),
    sendLinkResponse: vi.fn(),
}));

vi.mock('../src/link_new_device', () => ({
    beginLinkRequest: vi.fn(),
    awaitLinkResponse: vi.fn(),
    verifyLinkResponse: vi.fn(),
}));

import { beginLinkRequest, awaitLinkResponse, verifyLinkResponse } from '../src/link_new_device';
import { DeviceLinking } from '../src/DeviceLinking';

const LOCAL_KEY = new Uint8Array(33).fill(0x05);
const PRIMARY_KEY = new Uint8Array(33).fill(0x09);
const ACCOUNT_HANDLE = 'account-handle-fixture';
const ASSIGNED_DEVICE_ID = 3;
const SIGNED_LIST = new Uint8Array([0x99, 0x88]);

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

const put = vi.fn();
const storageGate = { put, get: vi.fn().mockResolvedValue(null) } as unknown as StorageGate;
const onLinked = vi.fn();

/** Show this device's code and wait until the safety number is on screen. */
async function reachSafetyNumber(): Promise<void> {
    render(
        <DeviceLinking
            localIdentityKey={LOCAL_KEY}
            transport={transport}
            identityHandle={identityHandle}
            storageGate={storageGate}
            accountHandle={ACCOUNT_HANDLE}
            onLinked={onLinked}
        />,
    );
    fireEvent.click(await screen.findByText('Show QR code (this device)'));
    await screen.findByTestId('link-safety-number');
}

function confirmAndAuthorize(): void {
    fireEvent.click(screen.getByLabelText('Safety number matches on both devices'));
    fireEvent.click(screen.getByText('Authorize device'));
}

beforeEach(() => {
    vi.clearAllMocks();
    put.mockResolvedValue(undefined);
    vi.mocked(beginLinkRequest).mockResolvedValue({
        qrPayload: '05a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f',
        linkKey: 'link-key-fixture',
        receiverSession: { id: 'receiver-session-fixture' } as unknown as SessionHandle,
        bundleBytes: new Uint8Array([0xde, 0xad]),
    });
    vi.mocked(awaitLinkResponse).mockResolvedValue({
        accountHandle: ACCOUNT_HANDLE,
        deviceId: ASSIGNED_DEVICE_ID,
        primaryPublicKey: PRIMARY_KEY,
        signedListBytes: SIGNED_LIST,
    });
    vi.mocked(verifyLinkResponse).mockReturnValue({
        accountHandle: ACCOUNT_HANDLE,
        deviceId: ASSIGNED_DEVICE_ID,
        primaryKey: PRIMARY_KEY,
        version: 8,
        deviceList: {
            version: 8,
            devices: [
                { deviceId: 0, identityKey: PRIMARY_KEY, bundleBytes: new Uint8Array([0x01]) },
                {
                    deviceId: ASSIGNED_DEVICE_ID,
                    identityKey: LOCAL_KEY,
                    bundleBytes: new Uint8Array([0x02]),
                },
            ],
        },
        safetyNumber: '1234567890',
    });
});

afterEach(() => {
    cleanup();
});

describe('DeviceLinking: telling the caller this device is linked', () => {
    it('reports the account and device id once the link is confirmed and saved', async () => {
        await reachSafetyNumber();

        confirmAndAuthorize();

        await screen.findByText('Device linked successfully!');
        expect(onLinked).toHaveBeenCalledWith({
            accountHandle: ACCOUNT_HANDLE,
            deviceId: ASSIGNED_DEVICE_ID,
        });
    });

    it('reports the link exactly once', async () => {
        await reachSafetyNumber();

        confirmAndAuthorize();
        fireEvent.click(screen.getByText('Authorize device'));

        await screen.findByText('Device linked successfully!');
        expect(onLinked).toHaveBeenCalledTimes(1);
    });

    it('reports nothing while the safety number is still unconfirmed', async () => {
        await reachSafetyNumber();

        expect(onLinked).not.toHaveBeenCalled();
    });

    it('reports nothing when the link record cannot be saved', async () => {
        put.mockRejectedValue(new Error('storage unavailable'));
        await reachSafetyNumber();

        confirmAndAuthorize();

        await waitFor(() => {
            expect(put).toHaveBeenCalledTimes(1);
        });
        expect(onLinked).not.toHaveBeenCalled();
    });
});
