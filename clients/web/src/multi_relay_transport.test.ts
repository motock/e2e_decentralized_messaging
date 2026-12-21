// @vitest-environment jsdom
import { describe, it, expect, beforeEach, vi } from 'vitest';
import {
    MAX_RELAYS,
    MultiRelayTransport,
    clearRelayWsUrls,
    getRelayWsUrls,
    parseRelayUrlList,
    saveRelayWsUrls,
    type RelayOps,
} from './multi_relay_transport';

const ENVELOPE = new Uint8Array([1, 2, 3]);
const BUNDLE = new Uint8Array([9, 9]);
const NOT_FOUND = new Error('NotFound');
const DOWN = new Error('WebSocket connection failed');

/** A relay whose every op succeeds; individual ops are overridden per test. */
function relay(overrides: Partial<RelayOps> = {}): RelayOps {
    return {
        authenticate: vi.fn().mockResolvedValue(undefined),
        publishPrekey: vi.fn().mockResolvedValue(undefined),
        lookupPrekey: vi.fn().mockResolvedValue(BUNDLE),
        publishDiscovery: vi.fn().mockResolvedValue(undefined),
        lookupDiscovery: vi.fn().mockResolvedValue(BUNDLE),
        sendEnvelope: vi.fn().mockResolvedValue(undefined),
        pickupEnvelope: vi.fn().mockResolvedValue(ENVELOPE),
        close: vi.fn(),
        ...overrides,
    };
}

function numberedRelays(count: number): string[] {
    return Array.from({ length: count }, (_, n) => `wss://relay${n}.example.com`);
}

describe('parseRelayUrlList', () => {
    it('keeps addresses in the order given', () => {
        expect(parseRelayUrlList(['wss://b.example.com', 'ws://localhost:8000'])).toEqual([
            'wss://b.example.com',
            'ws://localhost:8000',
        ]);
    });

    it('trims whitespace around an address', () => {
        expect(parseRelayUrlList([' wss://a.example.com '])).toEqual(['wss://a.example.com']);
    });

    it('keeps a repeated address once', () => {
        expect(parseRelayUrlList(['wss://a.example.com', 'wss://a.example.com'])).toEqual([
            'wss://a.example.com',
        ]);
    });

    it('rejects the whole list when one entry is not a websocket address', () => {
        expect(parseRelayUrlList(['wss://a.example.com', 'https://b.example.com'])).toBeNull();
    });

    it('rejects the whole list when one entry is not a string', () => {
        expect(parseRelayUrlList(['wss://a.example.com', 7])).toBeNull();
    });

    it('rejects an entry that is not a URL at all', () => {
        expect(parseRelayUrlList(['not a url'])).toBeNull();
    });

    it('rejects an empty list', () => {
        expect(parseRelayUrlList([])).toBeNull();
    });

    it('rejects a value that is not an array', () => {
        expect(parseRelayUrlList('wss://a.example.com')).toBeNull();
    });

    it('accepts the maximum number of relays', () => {
        expect(parseRelayUrlList(numberedRelays(MAX_RELAYS))).toHaveLength(MAX_RELAYS);
    });

    it('rejects one relay more than the maximum', () => {
        expect(parseRelayUrlList(numberedRelays(MAX_RELAYS + 1))).toBeNull();
    });
});

describe('stored relay list', () => {
    beforeEach(() => {
        localStorage.clear();
    });

    it('falls back to the single configured address when no list is stored', () => {
        localStorage.setItem('relayWsUrl', 'wss://single.example.com');

        expect(getRelayWsUrls()).toEqual(['wss://single.example.com']);
    });

    it('returns the stored list in order', () => {
        saveRelayWsUrls(['wss://a.example.com', 'wss://b.example.com']);

        expect(getRelayWsUrls()).toEqual(['wss://a.example.com', 'wss://b.example.com']);
    });

    it('prefers the stored list over the single configured address', () => {
        localStorage.setItem('relayWsUrl', 'wss://single.example.com');
        saveRelayWsUrls(['wss://a.example.com']);

        expect(getRelayWsUrls()).toEqual(['wss://a.example.com']);
    });

    it('falls back to the single address when the stored list is not JSON', () => {
        localStorage.setItem('relayWsUrl', 'wss://single.example.com');
        localStorage.setItem('relayWsUrls', '{not json');

        expect(getRelayWsUrls()).toEqual(['wss://single.example.com']);
    });

    it('falls back to the single address when the stored list holds an invalid entry', () => {
        localStorage.setItem('relayWsUrl', 'wss://single.example.com');
        localStorage.setItem('relayWsUrls', JSON.stringify(['wss://a.example.com', 'ftp://b.example.com']));

        expect(getRelayWsUrls()).toEqual(['wss://single.example.com']);
    });

    it('refuses to save an invalid list', () => {
        expect(() => saveRelayWsUrls(['https://a.example.com'])).toThrow(
            'relay list must hold 1 to 8 ws:// or wss:// addresses',
        );
    });

    it('stores nothing when the list is invalid', () => {
        try {
            saveRelayWsUrls([]);
        } catch {
            // the rejection is asserted by the test above
        }

        expect(localStorage.getItem('relayWsUrls')).toBeNull();
    });

    it('returns to the single address after the list is cleared', () => {
        localStorage.setItem('relayWsUrl', 'wss://single.example.com');
        saveRelayWsUrls(['wss://a.example.com']);

        clearRelayWsUrls();

        expect(getRelayWsUrls()).toEqual(['wss://single.example.com']);
    });
});

describe('MultiRelayTransport', () => {
    it('refuses to be built with no relays', () => {
        expect(() => new MultiRelayTransport([])).toThrow('at least one relay is required');
    });

    it('sends to the first relay only when it accepts', async () => {
        const [first, second] = [relay(), relay()];

        await new MultiRelayTransport([first, second]).sendEnvelope('bob', ENVELOPE);

        expect(second.sendEnvelope).not.toHaveBeenCalled();
    });

    it('fails over to the second relay when the first rejects the send', async () => {
        const first = relay({ sendEnvelope: vi.fn().mockRejectedValue(DOWN) });
        const second = relay();

        await new MultiRelayTransport([first, second]).sendEnvelope('bob', ENVELOPE);

        expect(second.sendEnvelope).toHaveBeenCalledWith('bob', ENVELOPE);
    });

    it('rejects the send with the last error when every relay rejects it', async () => {
        const first = relay({ sendEnvelope: vi.fn().mockRejectedValue(DOWN) });
        const second = relay({ sendEnvelope: vi.fn().mockRejectedValue(new Error('QueueFull')) });

        await expect(new MultiRelayTransport([first, second]).sendEnvelope('bob', ENVELOPE)).rejects.toThrow(
            'QueueFull',
        );
    });

    it('publishes the prekey bundle to every relay', async () => {
        const [first, second] = [relay(), relay()];

        await new MultiRelayTransport([first, second]).publishPrekey('alice', BUNDLE);

        expect(second.publishPrekey).toHaveBeenCalledWith('alice', BUNDLE);
    });

    it('resolves the publish when only one relay stores the bundle', async () => {
        const first = relay({ publishPrekey: vi.fn().mockRejectedValue(DOWN) });

        await expect(new MultiRelayTransport([first, relay()]).publishPrekey('alice', BUNDLE)).resolves.toBeUndefined();
    });

    it('rejects the publish when no relay stores the bundle', async () => {
        const first = relay({ publishPrekey: vi.fn().mockRejectedValue(DOWN) });
        const second = relay({ publishPrekey: vi.fn().mockRejectedValue(DOWN) });

        await expect(new MultiRelayTransport([first, second]).publishPrekey('alice', BUNDLE)).rejects.toBe(DOWN);
    });

    it('publishes the device list to every relay', async () => {
        const [first, second] = [relay(), relay()];

        await new MultiRelayTransport([first, second]).publishDiscovery('alice', BUNDLE);

        expect(second.publishDiscovery).toHaveBeenCalledWith('alice', BUNDLE);
    });

    it('rejects the device-list publish when no relay stores it', async () => {
        const first = relay({ publishDiscovery: vi.fn().mockRejectedValue(DOWN) });

        await expect(new MultiRelayTransport([first]).publishDiscovery('alice', BUNDLE)).rejects.toBe(DOWN);
    });

    it('authenticates on every relay', async () => {
        const [first, second] = [relay(), relay()];

        await new MultiRelayTransport([first, second]).authenticate('alice');

        expect(second.authenticate).toHaveBeenCalledWith('alice');
    });

    it('rejects authentication when every relay refuses it', async () => {
        const refused = new Error('Unauthorized');
        const first = relay({ authenticate: vi.fn().mockRejectedValue(refused) });

        await expect(new MultiRelayTransport([first]).authenticate('alice')).rejects.toBe(refused);
    });

    it('looks up the prekey bundle on the second relay when the first has none', async () => {
        const first = relay({ lookupPrekey: vi.fn().mockRejectedValue(NOT_FOUND) });
        const second = relay({ lookupPrekey: vi.fn().mockResolvedValue(new Uint8Array([7])) });

        const bundle = await new MultiRelayTransport([first, second]).lookupPrekey('bob');

        expect(Array.from(bundle)).toEqual([7]);
    });

    it('does not ask the second relay for a bundle the first relay returned', async () => {
        const [first, second] = [relay(), relay()];

        await new MultiRelayTransport([first, second]).lookupPrekey('bob');

        expect(second.lookupPrekey).not.toHaveBeenCalled();
    });

    it('reports NotFound for a prekey lookup when one relay has none and another is unreachable', async () => {
        const first = relay({ lookupPrekey: vi.fn().mockRejectedValue(NOT_FOUND) });
        const second = relay({ lookupPrekey: vi.fn().mockRejectedValue(DOWN) });

        await expect(new MultiRelayTransport([first, second]).lookupPrekey('bob')).rejects.toBe(NOT_FOUND);
    });

    it('returns the device list from the second relay when the first has none', async () => {
        const first = relay({ lookupDiscovery: vi.fn().mockResolvedValue(null) });
        const second = relay({ lookupDiscovery: vi.fn().mockResolvedValue(new Uint8Array([5])) });

        const blob = await new MultiRelayTransport([first, second]).lookupDiscovery('bob');

        expect(Array.from(blob!)).toEqual([5]);
    });

    it('returns null for the device list when a relay answered and none has one', async () => {
        const first = relay({ lookupDiscovery: vi.fn().mockRejectedValue(DOWN) });
        const second = relay({ lookupDiscovery: vi.fn().mockResolvedValue(null) });

        await expect(new MultiRelayTransport([first, second]).lookupDiscovery('bob')).resolves.toBeNull();
    });

    it('rejects the device-list lookup when no relay answered', async () => {
        const first = relay({ lookupDiscovery: vi.fn().mockRejectedValue(DOWN) });

        await expect(new MultiRelayTransport([first]).lookupDiscovery('bob')).rejects.toBe(DOWN);
    });

    it('picks up mail left on the second relay when the first is empty', async () => {
        const first = relay({ pickupEnvelope: vi.fn().mockRejectedValue(NOT_FOUND) });
        const second = relay({ pickupEnvelope: vi.fn().mockResolvedValue(new Uint8Array([4])) });

        const envelope = await new MultiRelayTransport([first, second]).pickupEnvelope('alice');

        expect(Array.from(envelope)).toEqual([4]);
    });

    it('returns the picked-up envelope object unchanged, so its kind tag survives', async () => {
        const tagged = Object.assign(new Uint8Array([4]), { kind: 'group' });
        const first = relay({ pickupEnvelope: vi.fn().mockResolvedValue(tagged) });

        const envelope = await new MultiRelayTransport([first]).pickupEnvelope('alice');

        expect(envelope).toBe(tagged);
    });

    it('reports an empty mailbox when one relay is empty and another is unreachable', async () => {
        const first = relay({ pickupEnvelope: vi.fn().mockRejectedValue(DOWN) });
        const second = relay({ pickupEnvelope: vi.fn().mockRejectedValue(NOT_FOUND) });

        await expect(new MultiRelayTransport([first, second]).pickupEnvelope('alice')).rejects.toBe(NOT_FOUND);
    });

    it('rejects the pickup with the failure when no relay could be reached', async () => {
        const first = relay({ pickupEnvelope: vi.fn().mockRejectedValue(DOWN) });

        await expect(new MultiRelayTransport([first]).pickupEnvelope('alice')).rejects.toBe(DOWN);
    });

    it('closes every relay connection', () => {
        const [first, second] = [relay(), relay()];

        new MultiRelayTransport([first, second]).close();

        expect(second.close).toHaveBeenCalledTimes(1);
    });
});
