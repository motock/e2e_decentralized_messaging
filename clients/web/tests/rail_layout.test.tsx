/** @vitest-environment jsdom */
//
// The left rail: the relay panel keeps its address field folded away while the
// relay works and opens it when the relay cannot be reached, and the identity
// card shows the recipient ID in groups without changing the ID itself.

import '@testing-library/jest-dom';
import { render, screen, fireEvent } from '@testing-library/react';
import { describe, test, expect, vi } from 'vitest';

vi.mock('../../../core/bindings/wasm/pkg/index.js', () => ({}));
vi.mock('../src/wasm_init', () => ({ ensureWasmInit: async () => {} }));

import { RelayConnectionPanel } from '../src/useRelayConnection';

const RELAY = 'ws://relay.example.test:8000';

function renderPanel(status: 'connecting' | 'connected' | 'unreachable', error: string | null = null) {
    const props = {
        error,
        resolvedUrl: RELAY,
        relayUrl: RELAY,
        onRelayUrlChange: vi.fn(),
        onRetry: vi.fn(),
    };
    const view = render(<RelayConnectionPanel status={status} {...props} />);
    const settings = view.container.querySelector('details.rail-relay-settings') as HTMLDetailsElement;
    return {
        settings,
        props,
        setStatus: (next: 'connecting' | 'connected' | 'unreachable') =>
            view.rerender(<RelayConnectionPanel status={next} {...props} />),
    };
}

describe('relay panel address field', () => {
    test('is folded away while the relay is connected', () => {
        const { settings } = renderPanel('connected');

        expect(settings.open).toBe(false);
    });

    test('is folded away while the relay is still connecting', () => {
        const { settings } = renderPanel('connecting');

        expect(settings.open).toBe(false);
    });

    test('is open when the relay cannot be reached', () => {
        const { settings } = renderPanel('unreachable', 'relay unreachable');

        expect(settings.open).toBe(true);
    });

    test('opens by itself when a working relay becomes unreachable', () => {
        const { settings, setStatus } = renderPanel('connected');

        setStatus('unreachable');

        expect(settings.open).toBe(true);
    });

    test('stays open after the relay comes back, so a half-typed address is not hidden', () => {
        const { settings, setStatus } = renderPanel('unreachable', 'relay unreachable');

        setStatus('connected');

        expect(settings.open).toBe(true);
    });

    test('holds the address field, so the field is reachable from the summary', () => {
        const { settings } = renderPanel('connected');

        expect(settings).toContainElement(screen.getByLabelText('Relay URL'));
    });

    test('shows the address in use on the summary line', () => {
        const { settings } = renderPanel('connected');

        expect(settings.querySelector('summary')).toHaveTextContent(RELAY);
    });

    test('keeps a validation error outside the folded part', () => {
        const { settings, props } = renderPanel('connected');
        fireEvent.change(screen.getByLabelText('Relay URL'), { target: { value: 'http://not-a-relay' } });

        fireEvent.click(screen.getByRole('button', { name: 'Apply' }));

        expect(settings).not.toContainElement(screen.getByRole('alert'));
        expect(props.onRelayUrlChange).not.toHaveBeenCalled();
    });

    test('keeps the unencrypted-relay warning outside the folded part', () => {
        const { settings } = renderPanel('connected');
        fireEvent.change(screen.getByLabelText('Relay URL'), { target: { value: 'ws://192.0.2.7:8000' } });

        fireEvent.click(screen.getByRole('button', { name: 'Apply' }));

        const warning = screen.getByText(/unencrypted relay connection/i);
        expect(settings).not.toContainElement(warning);
    });
});
