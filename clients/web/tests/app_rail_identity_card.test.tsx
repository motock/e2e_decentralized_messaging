/** @vitest-environment jsdom */
//
// The left rail's identity card and section list, through the real App.
//
// The card shows the recipient ID in groups of four so it can be read aloud,
// but the ID a person copies, and the ID other code reads from the card, must
// stay the exact string. The section buttons carry a one-line hint that must
// not become part of the button's own text.

import '@testing-library/jest-dom';
import { render, screen, waitFor, fireEvent, within } from '@testing-library/react';
import fakeIndexedDB from 'fake-indexeddb';
import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest';

// App.tsx and Conversation read `globalThis.indexedDB` directly.
(globalThis as any).indexedDB = fakeIndexedDB;

// WASM mock
const keypairs: { priv: Uint8Array; pub: Uint8Array }[] = [];

function makeKeypair() {
    const priv = new Uint8Array(32);
    for (let i = 0; i < 32; i++) priv[i] = Math.floor(Math.random() * 256);
    const pub = new Uint8Array(33);
    pub[0] = 5;
    for (let i = 0; i < 32; i++) pub[i + 1] = priv[i] ^ 0x5a;
    return { priv, pub };
}

vi.mock('../../../core/bindings/wasm/pkg/index.js', () => ({
    generate_identity: () => {
        const kp = makeKeypair();
        keypairs.push(kp);
        return {
            public_bytes: () => kp.pub.slice(),
            private_bytes: () => kp.priv.slice(),
        };
    },
    identity_from_bytes: (bytes: Uint8Array) => {
        const match = keypairs.find((kp) => kp.priv.every((b, i) => b === bytes[i]));
        if (match) {
            return {
                public_bytes: () => match.pub.slice(),
                private_bytes: () => match.priv.slice(),
            };
        }
        const priv = bytes.slice();
        const pub = new Uint8Array(33);
        pub[0] = 5;
        for (let i = 0; i < 32; i++) pub[i + 1] = priv[i] ^ 0x5a;
        return { public_bytes: () => pub, private_bytes: () => priv };
    },
    generate_prekey_bundle: () => new Uint8Array([1, 2, 3, 4, 5]),
    create_receiver_session: () => ({ _mock: 'receiver-session' }),
    publish_bundle_bytes: () => new Uint8Array([1, 2, 3, 4, 5]),
    derive_safety_number: () => '00000 00000',
    sign_relay_auth: () => new Uint8Array(64),
}));
vi.mock('../src/wasm_init', () => ({ ensureWasmInit: async () => {} }));

// Storage key mock
vi.mock('../src/storage_key', () => ({
    getStorageKey: () => new Uint8Array(32),
    getStoragePassword: () => null,
}));

import App from '../src/App';

function b64(bytes: Uint8Array): string {
    let s = '';
    for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
    return btoa(s);
}

/** A difficulty-0 challenge so the PoW solver succeeds on its first candidate. */
function trivialChallenge(): string {
    const context = new TextEncoder().encode('ws-relay-v1');
    const wire = new Uint8Array(2 + context.length + 16 + 4);
    wire[0] = 0;
    wire[1] = context.length;
    wire.set(context, 2);
    return b64(wire);
}

/** Fake relay socket: every op succeeds, and a pickup finds nothing. */
class QuietWebSocket {
    static OPEN = 1;

    readyState = 1;
    onopen: (() => void) | null = null;
    onmessage: ((ev: { data: string }) => void) | null = null;
    onerror: (() => void) | null = null;
    onclose: (() => void) | null = null;

    constructor(public url: string) {
        queueMicrotask(() => this.onopen?.());
    }

    send(data: string) {
        const req = JSON.parse(data);
        let resp: any;
        if (req.op === 'challenge') {
            resp = { ok: true, challenge: trivialChallenge(), challenge_id: 'cid' };
        } else if (req.op.startsWith('pickup') || req.op.startsWith('lookup')) {
            resp = { ok: false, error: 'NotFound' };
        } else {
            resp = { ok: true };
        }
        queueMicrotask(() => this.onmessage?.({ data: JSON.stringify(resp) }));
    }

    close() {}
}

const writeText = vi.fn();

/** Renders App and returns the identity card once the identity has loaded. */
async function renderCard(): Promise<HTMLElement> {
    render(<App />);
    return screen.findByTitle('Copy your recipient ID');
}

beforeEach(() => {
    keypairs.length = 0;
    (globalThis as any).WebSocket = QuietWebSocket;
    localStorage.clear();
    writeText.mockReset();
    writeText.mockResolvedValue(undefined);
    Object.defineProperty(navigator, 'clipboard', { value: { writeText }, configurable: true });

    const dbs = (fakeIndexedDB as any)._databases;
    if (dbs && typeof dbs.clear === 'function') {
        dbs.clear();
    }
});

afterEach(() => {
    vi.restoreAllMocks();
    localStorage.clear();
});

describe('identity card', () => {
    test('shows the recipient ID in groups of four characters', async () => {
        const card = await renderCard();

        const groups = [...card.querySelectorAll('code span')].map((group) => group.textContent);

        expect(groups).toEqual(b64(keypairs[0].pub).match(/.{1,4}/g));
    });

    test('keeps the text of the ID exact, with nothing between the groups', async () => {
        const card = await renderCard();

        expect(card.querySelector('code')!.textContent).toBe(b64(keypairs[0].pub));
    });

    test('copies the exact ID, not the grouped form', async () => {
        const card = await renderCard();

        fireEvent.click(card);

        await waitFor(() => expect(writeText).toHaveBeenCalledWith(b64(keypairs[0].pub)));
    });

    test('says Copied after a successful copy', async () => {
        const card = await renderCard();

        fireEvent.click(card);

        expect(await within(card).findByText('Copied!')).toBeInTheDocument();
    });

    test('does not say Copied when the clipboard refuses', async () => {
        writeText.mockRejectedValue(new Error('denied'));
        const card = await renderCard();

        fireEvent.click(card);

        await waitFor(() => expect(writeText).toHaveBeenCalled());
        expect(within(card).queryByText('Copied!')).not.toBeInTheDocument();
        expect(within(card).getByText('Copy')).toBeInTheDocument();
    });

    test('carries the identity seal', async () => {
        const card = await renderCard();

        expect(within(card).getByRole('img', { name: 'Your identity seal' })).toBeInTheDocument();
    });
});

describe('section list', () => {
    test('names each section with its bare name as the button text', async () => {
        await renderCard();

        const names = [...document.querySelectorAll('.rail-nav-item')].map((item) => item.textContent);

        expect(names).toEqual(['Direct', 'Group', 'Link', 'Backup']);
    });

    test('gives every section a one-line hint', async () => {
        await renderCard();

        const hints = [...document.querySelectorAll('.rail-nav-item')].map((item) => item.getAttribute('data-hint'));

        expect(hints).toEqual([
            'One person',
            'Several people',
            'Add another device to this account',
            'Save or restore this identity',
        ]);
    });

    test('marks only the open section as current', async () => {
        await renderCard();

        fireEvent.click(screen.getByRole('button', { name: 'Backup' }));

        const current = [...document.querySelectorAll('.rail-nav-item[aria-current="page"]')].map((item) => item.textContent);
        expect(current).toEqual(['Backup']);
    });
});
