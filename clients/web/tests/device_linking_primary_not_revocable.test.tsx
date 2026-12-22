/** @vitest-environment jsdom */
/**
 * WB-12: the linked-devices list never offers a revoke control for device 0.
 *
 * Device 0 is the account's primary device. `revokeDevice` refuses it, so a
 * "Revoke device 0" button could only ever fail. The list still names device 0;
 * it just has no revoke button. Every other device keeps its button.
 */

import '@testing-library/jest-dom';
import { describe, it, expect, afterEach, vi } from 'vitest';
import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import type { DeviceListEntry } from '../src/Conversation';

vi.mock('../../../core/bindings/wasm/pkg/index.js', () => ({}));
vi.mock('../src/wasm_init', () => ({ ensureWasmInit: async () => {} }));

import { DeviceLinking } from '../src/DeviceLinking';

const LOCAL_KEY = new Uint8Array(33).fill(0x05);

function device(deviceId: number): DeviceListEntry {
    return {
        deviceId,
        identityKey: new Uint8Array(33).fill(0x10 + deviceId),
        bundleBytes: new Uint8Array([deviceId, 0x01]),
    };
}

async function renderList(deviceIds: number[], onRevokeDevice = vi.fn()) {
    render(
        <DeviceLinking
            localIdentityKey={LOCAL_KEY}
            deviceList={{ version: 3, devices: deviceIds.map(device) }}
            onRevokeDevice={onRevokeDevice}
        />,
    );
    // The screen shows a loading line until the core reports ready.
    await screen.findByText('Linked devices');
    return onRevokeDevice;
}

afterEach(() => {
    cleanup();
});

describe('WB-12: device 0 has no revoke control', () => {
    it('should_not_offer_a_revoke_button_for_device_0', async () => {
        await renderList([0, 1]);

        expect(screen.queryByRole('button', { name: 'Revoke device 0' })).toBeNull();
    });

    it('should_still_list_device_0_by_name', async () => {
        await renderList([0, 1]);

        expect(screen.getByText('Device 0')).toBeInTheDocument();
    });

    it('should_keep_the_revoke_button_for_a_linked_device', async () => {
        await renderList([0, 1]);

        expect(screen.getByRole('button', { name: 'Revoke device 1' })).toBeInTheDocument();
    });

    it('should_offer_no_revoke_button_at_all_when_only_device_0_is_listed', async () => {
        await renderList([0]);

        expect(screen.queryAllByRole('button', { name: /^Revoke device / })).toHaveLength(0);
    });

    it('should_keep_a_revoke_button_for_every_device_other_than_0', async () => {
        await renderList([0, 1, 2]);

        const labels = screen
            .getAllByRole('button', { name: /^Revoke device / })
            .map((button) => button.textContent);
        expect(labels).toEqual(['Revoke device 1', 'Revoke device 2']);
    });

    it('should_pass_the_clicked_linked_device_id_to_the_revoke_handler', async () => {
        const onRevokeDevice = await renderList([0, 2]);

        fireEvent.click(screen.getByRole('button', { name: 'Revoke device 2' }));

        expect(onRevokeDevice).toHaveBeenCalledTimes(1);
        expect(onRevokeDevice).toHaveBeenCalledWith(2);
    });
});
