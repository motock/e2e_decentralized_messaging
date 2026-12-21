import { describe, it, expect, beforeEach, vi } from 'vitest';

const created = vi.hoisted(() => [] as Array<{ args: unknown[]; close: ReturnType<typeof vi.fn> }>);

vi.mock('./relay_transport', () => ({
    getRelayWsUrl: () => 'ws://single.example:8000',
    RelayTransport: class {
        args: unknown[];
        close = vi.fn();
        constructor(...args: unknown[]) {
            this.args = args;
            created.push(this);
        }
    },
}));

import { MultiRelayTransport, connectRelays, splitRelayList } from './multi_relay_transport';

beforeEach(() => {
    created.length = 0;
});

describe('splitRelayList', () => {
    it('returns a single address as a one-entry list', () => {
        expect(splitRelayList('wss://a.example.com')).toEqual(['wss://a.example.com']);
    });

    it('splits on commas and trims each entry', () => {
        expect(splitRelayList(' wss://a.example.com , wss://b.example.com ')).toEqual([
            'wss://a.example.com',
            'wss://b.example.com',
        ]);
    });

    it('drops empty entries', () => {
        expect(splitRelayList('wss://a.example.com,,wss://b.example.com,')).toEqual([
            'wss://a.example.com',
            'wss://b.example.com',
        ]);
    });

    it('returns an empty list for blank text', () => {
        expect(splitRelayList('  ')).toEqual([]);
    });
});

describe('connectRelays', () => {
    it('returns the plain relay transport itself for one relay', () => {
        const transport = connectRelays(['ws://a.example:1']);

        expect(transport).toBe(created[0]);
    });

    it('constructs the single transport with the address alone when no kind is given', () => {
        connectRelays(['ws://a.example:1']);

        expect(created[0].args).toEqual(['ws://a.example:1']);
    });

    it('passes the kind and options to the transport', () => {
        const options = { getAuthSigner: () => null };

        connectRelays(['ws://a.example:1'], 'group', options);

        expect(created[0].args).toEqual(['ws://a.example:1', 'group', options]);
    });

    it('returns a multi-relay transport for two relays', () => {
        expect(connectRelays(['ws://a.example:1', 'ws://b.example:1'])).toBeInstanceOf(MultiRelayTransport);
    });

    it('constructs one transport per relay, in order', () => {
        connectRelays(['ws://a.example:1', 'ws://b.example:1'], 'direct');

        expect(created.map((transport) => transport.args)).toEqual([
            ['ws://a.example:1', 'direct'],
            ['ws://b.example:1', 'direct'],
        ]);
    });

    it('closes every underlying transport when the multi-relay transport is closed', () => {
        connectRelays(['ws://a.example:1', 'ws://b.example:1']).close();

        expect(created[1].close).toHaveBeenCalledTimes(1);
    });

    it('refuses an empty relay list', () => {
        expect(() => connectRelays([])).toThrow('at least one relay is required');
    });
});
