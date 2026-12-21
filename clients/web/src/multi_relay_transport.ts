//! Several relays used as one.
//!
//! A client holds its own list of relays. Keys and device lists are published
//! to every relay in the list, mail is picked up from every relay, and a
//! message is handed to the first relay that accepts it. One accepted copy is
//! enough because the recipient polls all of its relays; a second copy would
//! reach it as a duplicate it cannot decrypt.
//!
//! Relays do not talk to each other, so two people can exchange messages only
//! if their lists share at least one relay.

import { getRelayWsUrl, RelayTransport, type RelayTransportOptions } from './relay_transport';

const RELAY_LIST_KEY = 'relayWsUrls';

/** The most relays one client may list. Every poll visits each of them. */
export const MAX_RELAYS = 8;

/** The relay operations the app uses. `RelayTransport` satisfies it. */
export interface RelayOps {
    authenticate(recipientId: string): Promise<void>;
    publishPrekey(recipientId: string, bundle: Uint8Array): Promise<void>;
    lookupPrekey(recipientId: string): Promise<Uint8Array>;
    publishDiscovery(recipientId: string, blob: Uint8Array): Promise<void>;
    lookupDiscovery(recipientId: string): Promise<Uint8Array | null>;
    sendEnvelope(recipientId: string, envelope: Uint8Array): Promise<void>;
    pickupEnvelope(recipientId: string): Promise<Uint8Array>;
    close(): void;
}

function isRelayUrl(value: string): boolean {
    try {
        const { protocol, hostname } = new URL(value);
        return (protocol === 'ws:' || protocol === 'wss:') && hostname !== '';
    } catch {
        return false;
    }
}

/**
 * Validate a relay list: trims each entry and keeps a repeated address once,
 * in first-seen order.
 *
 * Returns `null` when the list is unusable: not an array, empty, longer than
 * `MAX_RELAYS`, or holding any entry that is not a `ws://` or `wss://` URL.
 * One bad entry rejects the whole list, so a typo cannot silently shrink the
 * set of relays in use.
 */
export function parseRelayUrlList(entries: unknown): string[] | null {
    if (!Array.isArray(entries)) return null;
    const urls: string[] = [];
    for (const entry of entries) {
        if (typeof entry !== 'string') return null;
        const url = entry.trim();
        if (!isRelayUrl(url)) return null;
        if (!urls.includes(url)) urls.push(url);
    }
    if (urls.length === 0 || urls.length > MAX_RELAYS) return null;
    return urls;
}

function readStoredRelayList(): string[] | null {
    if (typeof localStorage === 'undefined') return null;
    const raw = localStorage.getItem(RELAY_LIST_KEY);
    if (!raw) return null;
    try {
        return parseRelayUrlList(JSON.parse(raw));
    } catch {
        return null;
    }
}

/**
 * The relays this client uses, in order.
 *
 * `localStorage["relayWsUrls"]` (a JSON array) when it holds a valid list;
 * otherwise the single address `getRelayWsUrl()` resolves. Never empty.
 */
export function getRelayWsUrls(): string[] {
    return readStoredRelayList() ?? [getRelayWsUrl()];
}

/**
 * Store the relay list. Throws, and stores nothing, when the list is invalid
 * (see `parseRelayUrlList`). Returns the list as stored.
 */
export function saveRelayWsUrls(entries: string[]): string[] {
    const urls = parseRelayUrlList(entries);
    if (urls === null) {
        throw new Error(`relay list must hold 1 to ${MAX_RELAYS} ws:// or wss:// addresses`);
    }
    localStorage.setItem(RELAY_LIST_KEY, JSON.stringify(urls));
    return urls;
}

/** Forget the stored relay list, so `getRelayWsUrls` falls back to the single address. */
export function clearRelayWsUrls(): void {
    localStorage.removeItem(RELAY_LIST_KEY);
}

/** A relay's own "nothing stored for this id" answer, as opposed to a failure to ask. */
function isEmptyAnswer(error: unknown): boolean {
    return error instanceof Error && (error.message === 'NotFound' || error.message === 'Expired');
}

/**
 * What to throw when no relay produced a result: a relay's own "nothing here"
 * answer if any relay gave one, otherwise the last failure. A relay that could
 * not be reached must not hide the fact that another one answered.
 */
function mostInformative(errors: unknown[]): unknown {
    return errors.find(isEmptyAnswer) ?? errors[errors.length - 1];
}

export class MultiRelayTransport implements RelayOps {
    private readonly transports: RelayOps[];

    /** `transports` are tried in the order given. Throws when the list is empty. */
    constructor(transports: RelayOps[]) {
        if (transports.length === 0) throw new Error('at least one relay is required');
        this.transports = [...transports];
    }

    /** Run `op` on every relay. Resolves when at least one succeeds. */
    private async onEveryRelay(op: (transport: RelayOps) => Promise<void>): Promise<void> {
        const results = await Promise.allSettled(this.transports.map((transport) => op(transport)));
        if (results.some((result) => result.status === 'fulfilled')) return;
        throw mostInformative(
            results.map((result) => (result as PromiseRejectedResult).reason),
        );
    }

    /** Run `op` on each relay in order and return the first success. */
    private async onFirstRelay<T>(op: (transport: RelayOps) => Promise<T>): Promise<T> {
        const errors: unknown[] = [];
        for (const transport of this.transports) {
            try {
                return await op(transport);
            } catch (error) {
                errors.push(error);
            }
        }
        throw mostInformative(errors);
    }

    /** Prove mailbox ownership to every relay. Succeeds when at least one accepts. */
    authenticate(recipientId: string): Promise<void> {
        return this.onEveryRelay((transport) => transport.authenticate(recipientId));
    }

    /** Publish the prekey bundle to every relay. Succeeds when at least one stores it. */
    publishPrekey(recipientId: string, bundle: Uint8Array): Promise<void> {
        return this.onEveryRelay((transport) => transport.publishPrekey(recipientId, bundle));
    }

    /** The prekey bundle from the first relay that has one. */
    lookupPrekey(recipientId: string): Promise<Uint8Array> {
        return this.onFirstRelay((transport) => transport.lookupPrekey(recipientId));
    }

    /** Publish the device list to every relay. Succeeds when at least one stores it. */
    publishDiscovery(recipientId: string, blob: Uint8Array): Promise<void> {
        return this.onEveryRelay((transport) => transport.publishDiscovery(recipientId, blob));
    }

    /**
     * The device list from the first relay that has one; `null` when at least
     * one relay answered and none has a list. Throws when no relay answered.
     *
     * A relay that missed a publish can serve an older list. The list is
     * signed, so this can delay a device-list change but cannot forge one.
     */
    async lookupDiscovery(recipientId: string): Promise<Uint8Array | null> {
        const errors: unknown[] = [];
        let answered = false;
        for (const transport of this.transports) {
            try {
                const blob = await transport.lookupDiscovery(recipientId);
                if (blob !== null) return blob;
                answered = true;
            } catch (error) {
                errors.push(error);
            }
        }
        if (answered) return null;
        throw mostInformative(errors);
    }

    /** Hand the envelope to the first relay that acknowledges it, and stop there. */
    sendEnvelope(recipientId: string, envelope: Uint8Array): Promise<void> {
        return this.onFirstRelay((transport) => transport.sendEnvelope(recipientId, envelope));
    }

    /**
     * The next stored envelope from the first relay that has one. When none
     * has mail, throws a relay's own `NotFound` so callers treat it as an
     * empty mailbox even if another relay could not be reached.
     */
    pickupEnvelope(recipientId: string): Promise<Uint8Array> {
        return this.onFirstRelay((transport) => transport.pickupEnvelope(recipientId));
    }

    /** Close every relay connection. */
    close(): void {
        for (const transport of this.transports) transport.close();
    }
}

/**
 * Split a comma-separated relay list as a person types it: trims each entry
 * and drops empty ones. Does not validate the addresses.
 */
export function splitRelayList(text: string): string[] {
    return text
        .split(',')
        .map((entry) => entry.trim())
        .filter((entry) => entry !== '');
}

/**
 * Build the transport for a relay list.
 *
 * One relay gives a plain `RelayTransport`, exactly as if it had been
 * constructed directly. Several give a `MultiRelayTransport` over one
 * `RelayTransport` each. `args` (the envelope kind, then the options) are
 * passed to every `RelayTransport` unchanged. Throws when `urls` is empty.
 */
export function connectRelays(
    urls: string[],
    ...args: [kind?: string, options?: RelayTransportOptions]
): RelayOps {
    const transports = urls.map((url) => new RelayTransport(url, ...args));
    return transports.length === 1 ? transports[0] : new MultiRelayTransport(transports);
}
