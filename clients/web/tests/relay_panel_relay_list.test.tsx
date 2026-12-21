/** @vitest-environment jsdom */
import '@testing-library/jest-dom';
import { render, screen, fireEvent } from '@testing-library/react';
import React from 'react';
import { describe, test, expect, vi } from 'vitest';

vi.mock('../src/identity', () => ({
    publishPrekeyForIdentity: vi.fn(),
}));
vi.mock('../src/relay_transport', () => ({
    RelayTransport: function () {
        return { close() {} };
    },
    getRelayWsUrl: () => 'ws://localhost:8000',
}));

import { RelayConnectionPanel } from '../src/useRelayConnection';

/** Render the panel, type `value` into the relay field and press Apply. */
function applyRelayInput(value: string, relayUrl = 'ws://localhost:8000') {
    const onRelayUrlChange = vi.fn();
    render(
        <RelayConnectionPanel
            status="connected"
            error={null}
            resolvedUrl={relayUrl}
            relayUrl={relayUrl}
            onRelayUrlChange={onRelayUrlChange}
            onRetry={() => {}}
        />,
    );
    fireEvent.change(screen.getByLabelText(/relay url/i), { target: { value } });
    fireEvent.click(screen.getByRole('button', { name: /apply/i }));
    return onRelayUrlChange;
}

function numberedRelays(count: number): string {
    return Array.from({ length: count }, (_, n) => `wss://relay${n}.example.com`).join(',');
}

describe('RelayConnectionPanel with several relays', () => {
    test('applying two addresses reports them as one comma-separated list', () => {
        const onRelayUrlChange = applyRelayInput('wss://a.example.com,wss://b.example.com');

        expect(onRelayUrlChange).toHaveBeenCalledWith('wss://a.example.com, wss://b.example.com');
    });

    test('whitespace and empty entries are dropped from the list', () => {
        const onRelayUrlChange = applyRelayInput(' wss://a.example.com ,, wss://b.example.com , ');

        expect(onRelayUrlChange).toHaveBeenCalledWith('wss://a.example.com, wss://b.example.com');
    });

    test('a repeated address is reported once', () => {
        const onRelayUrlChange = applyRelayInput('wss://a.example.com,wss://b.example.com,wss://a.example.com');

        expect(onRelayUrlChange).toHaveBeenCalledWith('wss://a.example.com, wss://b.example.com');
    });

    test('one invalid address rejects the whole list', () => {
        const onRelayUrlChange = applyRelayInput('wss://a.example.com,https://b.example.com');

        expect(onRelayUrlChange).not.toHaveBeenCalled();
    });

    test('an invalid list shows a validation error', () => {
        applyRelayInput('wss://a.example.com,https://b.example.com');

        expect(screen.getByRole('alert')).toHaveTextContent(
            'Invalid relay URL — every address must start with ws:// or wss://',
        );
    });

    test('the maximum number of relays is accepted', () => {
        const onRelayUrlChange = applyRelayInput(numberedRelays(8));

        expect(onRelayUrlChange).toHaveBeenCalledTimes(1);
    });

    test('one relay more than the maximum is rejected', () => {
        const onRelayUrlChange = applyRelayInput(numberedRelays(9));

        expect(onRelayUrlChange).not.toHaveBeenCalled();
    });

    test('too many relays shows the limit', () => {
        applyRelayInput(numberedRelays(9));

        expect(screen.getByRole('alert')).toHaveTextContent('Too many relays — at most 8');
    });

    test('a list with an unencrypted remote relay shows the metadata warning', () => {
        applyRelayInput('wss://a.example.com,ws://b.example.com');

        expect(
            screen.getByText('Unencrypted relay connection to non-localhost host may expose metadata'),
        ).toBeInTheDocument();
    });

    test('a list of encrypted relays shows no metadata warning', () => {
        applyRelayInput('wss://a.example.com,wss://b.example.com');

        expect(screen.queryByText(/unencrypted relay connection/i)).not.toBeInTheDocument();
    });

    test('a configured list is shown in the field as typed-back text', () => {
        render(
            <RelayConnectionPanel
                status="connected"
                error={null}
                resolvedUrl="wss://a.example.com, wss://b.example.com"
                relayUrl="wss://a.example.com, wss://b.example.com"
                onRelayUrlChange={() => {}}
                onRetry={() => {}}
            />,
        );

        expect(screen.getByLabelText(/relay url/i)).toHaveValue('wss://a.example.com, wss://b.example.com');
    });

    test('the panel says how to enter several relays', () => {
        render(
            <RelayConnectionPanel
                status="connected"
                error={null}
                resolvedUrl="ws://localhost:8000"
                relayUrl="ws://localhost:8000"
                onRelayUrlChange={() => {}}
                onRetry={() => {}}
            />,
        );

        expect(screen.getByText('Separate several relays with commas.')).toBeInTheDocument();
    });
});
