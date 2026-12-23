/** @vitest-environment jsdom */
//
// Group mail that arrives while an invitation to its group is still waiting
// for an answer. Every group's mail arrives in the same mailbox and a pickup
// removes it from the relay, so the open group's view picks that mail up. It
// must keep it, unread, and read it once this client holds the group.
//
// The real core is used; only the relay and the database are stand-ins.

import '@testing-library/jest-dom';
import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, act, fireEvent } from '@testing-library/react';

let prekeyBundles: Record<string, Uint8Array>;
let mailboxes: Map<string, Uint8Array[]>;

vi.mock('../src/storage', () => {
    const store = new Map<string, unknown>();
    class MockStorageGate {
        async open() { return Promise.resolve(); }
        async get(_store: string, id: string) { return store.get(id) ?? null; }
        async put(_store: string, id: string, value: unknown) { store.set(id, value); }
    }
    (MockStorageGate as unknown as { __store: Map<string, unknown> }).__store = store;
    return { StorageGate: MockStorageGate, StoreName: 'string' };
});

vi.mock('../src/wasm_init', () => ({ ensureWasmInit: async () => {} }));
vi.mock('../src/storage_key', () => ({ getStorageKey: () => new Uint8Array(32) }));

import { StorageGate as MockStorageGate } from '../src/storage';
import { GroupConversation } from '../src/GroupConversation';
import {
    generate_identity,
    group_create,
    group_add_member,
    group_encrypt,
    generate_prekey_bundle,
    seal_for_identity,
} from '../../../core/bindings/wasm/pkg/index.js';
import { groupPayloadBytes, signedGroupFrame } from './signed_group_fixture';

type Identity = ReturnType<typeof generate_identity>;

const store = () => (MockStorageGate as unknown as { __store: Map<string, unknown> }).__store;
const idOf = (identity: Identity) => btoa(String.fromCharCode(...identity.public_bytes()));

/** The ID of a group this client is invited to and has not joined. */
const INVITED_GROUP_ID = 'c0c1c2c3c4c5c6c7c8c9cacbcccdcecf';
/** The ID of a group this client neither holds nor is invited to. */
const UNKNOWN_GROUP_ID = 'ffeeddccbbaa99887766554433221100';

async function flush() {
    await act(async () => {
        await vi.advanceTimersByTimeAsync(0);
    });
}

function makeTransport() {
    return {
        lookupPrekey: vi.fn(async (recipientId: string): Promise<Uint8Array> => {
            const bundle = prekeyBundles[recipientId];
            if (!bundle) throw new Error('relay: recipient not found');
            return bundle;
        }),
        sendEnvelope: vi.fn(async (recipientId: string, envelope: Uint8Array): Promise<void> => {
            if (!mailboxes.has(recipientId)) mailboxes.set(recipientId, []);
            mailboxes.get(recipientId)!.push(new Uint8Array(envelope));
        }),
        pickupEnvelope: vi.fn(async (recipientId: string): Promise<Uint8Array> => {
            const box = mailboxes.get(recipientId);
            if (!box || box.length === 0) throw new Error('NotFound');
            return box.shift()!;
        }),
    };
}

/**
 * This client with a group open whose only other member is `openMember`, and
 * an invitation from `creator` to another group waiting for an answer.
 */
async function clientWithAnInvitation() {
    const self = generate_identity();
    const selfPublic = self.public_bytes();
    const selfId = idOf(self);
    const openMember = generate_identity();
    const creator = generate_identity();
    const stranger = generate_identity();
    prekeyBundles[idOf(openMember)] = generate_prekey_bundle(openMember);

    const transport = makeTransport();
    render(<GroupConversation transport={transport} identity={self} selfRecipientId={selfId} />);
    await flush();
    fireEvent.click(screen.getByTestId('create-group-button'));
    await flush();
    fireEvent.change(screen.getByTestId('group-peer-id-input'), { target: { value: idOf(openMember) } });
    fireEvent.click(screen.getByTestId('add-peer-button'));
    await flush();

    store().set('group-invites', {
        version: 1,
        pending: [
            {
                groupId: INVITED_GROUP_ID,
                salt: 'aa'.repeat(16),
                inviteId: 'ab'.repeat(16),
                revision: 1,
                name: 'Invited group',
                members: [idOf(creator), selfId],
                creatorId: idOf(creator),
                receivedAt: 1,
            },
        ],
        answered: [],
        sent: [],
    });

    /** A message `sender` wrote for `groupId`, addressed to this client. */
    const messageFor = (sender: Identity, groupId: string, text: string) => {
        const senderGroup = group_add_member(group_create(sender), selfPublic);
        return signedGroupFrame(sender, group_encrypt(senderGroup, sender, groupPayloadBytes(sender, text, { groupId })), groupId);
    };
    /** Let one poll run, and whatever it starts. */
    const poll = async () => {
        await act(async () => {
            await vi.advanceTimersByTimeAsync(5000);
        });
        await flush();
    };
    /** Put `inner` in this client's mailbox, sealed to it, and let one poll run. */
    const deliver = async (inner: Uint8Array) => {
        await transport.sendEnvelope(selfId, seal_for_identity(selfPublic, inner));
        await poll();
    };
    /** What joining leaves in the store: the group is held, with its creator a member, and the invitation is gone. */
    const join = () => {
        const index = store().get('group-index') as { groups: unknown[] };
        store().set('group-index', {
            ...index,
            groups: [...index.groups, { id: INVITED_GROUP_ID, name: 'Invited group', createdAt: 1 }],
        });
        store().set(`group-state:${INVITED_GROUP_ID}`, {
            members: [{ recipientId: idOf(creator), publicBytes: Array.from(creator.public_bytes()) }],
        });
        store().set('group-invites', { version: 1, pending: [], answered: [], sent: [] });
    };
    const keptCount = () => ((store().get('group-held-mail') as { held: unknown[] } | undefined)?.held ?? []).length;
    const joinedGroupTexts = () =>
        ((store().get(`group-messages:${INVITED_GROUP_ID}`) ?? []) as { plaintext: string }[]).map((message) => message.plaintext);
    return { openMember, creator, stranger, transport, messageFor, deliver, poll, join, keptCount, joinedGroupTexts };
}

beforeEach(() => {
    prekeyBundles = {};
    mailboxes = new Map();
    store().clear();
    vi.useFakeTimers();
});

afterEach(() => {
    vi.useRealTimers();
});

describe('group mail that arrives before its invitation is answered', () => {
    test('is kept', async () => {
        const { creator, messageFor, deliver, keptCount } = await clientWithAnInvitation();

        await deliver(messageFor(creator, INVITED_GROUP_ID, 'sent before I joined'));

        expect(keptCount()).toBe(1);
    });

    test('is not shown, stored as a message, or warned about', async () => {
        const { creator, messageFor, deliver, joinedGroupTexts } = await clientWithAnInvitation();

        await deliver(messageFor(creator, INVITED_GROUP_ID, 'sent before I joined'));

        expect(screen.queryByText('sent before I joined')).not.toBeInTheDocument();
        expect(joinedGroupTexts()).toEqual([]);
        expect(screen.queryByRole('alert')).not.toBeInTheDocument();
    });

    test('is not kept for a group this client is not invited to', async () => {
        const { creator, messageFor, deliver, keptCount } = await clientWithAnInvitation();

        await deliver(messageFor(creator, UNKNOWN_GROUP_ID, 'for nobody here'));

        expect(keptCount()).toBe(0);
    });

    test('stays kept while the invitation waits', async () => {
        const { creator, messageFor, deliver, poll, keptCount } = await clientWithAnInvitation();
        await deliver(messageFor(creator, INVITED_GROUP_ID, 'sent before I joined'));

        await poll();

        expect(keptCount()).toBe(1);
    });

    test('is kept along with the mail already waiting', async () => {
        const { creator, messageFor, deliver, keptCount } = await clientWithAnInvitation();
        await deliver(messageFor(creator, INVITED_GROUP_ID, 'sent before I joined'));

        await deliver(messageFor(creator, INVITED_GROUP_ID, 'a second one'));

        expect(keptCount()).toBe(2);
    });

    test('still lets a message for the open group through', async () => {
        const { openMember, creator, messageFor, deliver } = await clientWithAnInvitation();
        const openGroupId = (store().get('group-index') as { activeId: string }).activeId;
        await deliver(messageFor(creator, INVITED_GROUP_ID, 'sent before I joined'));

        await deliver(messageFor(openMember, openGroupId, 'for the open group'));

        expect(screen.getByText('for the open group')).toBeInTheDocument();
    });
});

describe('kept group mail once this client has joined the group', () => {
    test('is stored with the messages of that group', async () => {
        const { creator, messageFor, deliver, poll, join, joinedGroupTexts } = await clientWithAnInvitation();
        await deliver(messageFor(creator, INVITED_GROUP_ID, 'sent before I joined'));
        join();

        await poll();

        expect(joinedGroupTexts()).toEqual(['sent before I joined']);
    });

    test('is no longer kept', async () => {
        const { creator, messageFor, deliver, poll, join, keptCount } = await clientWithAnInvitation();
        await deliver(messageFor(creator, INVITED_GROUP_ID, 'sent before I joined'));
        join();

        await poll();

        expect(keptCount()).toBe(0);
    });

    test('is all read in one go, in the order it arrived', async () => {
        const { creator, messageFor, deliver, poll, join, joinedGroupTexts } = await clientWithAnInvitation();
        await deliver(messageFor(creator, INVITED_GROUP_ID, 'first'));
        await deliver(messageFor(creator, INVITED_GROUP_ID, 'second'));
        await deliver(messageFor(creator, INVITED_GROUP_ID, 'third'));
        join();

        await poll();

        expect(joinedGroupTexts()).toEqual(['first', 'second', 'third']);
    });

    test('is read before the relay is asked for more', async () => {
        const { creator, transport, messageFor, deliver, poll, join } = await clientWithAnInvitation();
        await deliver(messageFor(creator, INVITED_GROUP_ID, 'sent before I joined'));
        join();
        transport.pickupEnvelope.mockClear();
        transport.pickupEnvelope.mockImplementationOnce(async () => {
            expect(store().has(`group-messages:${INVITED_GROUP_ID}`)).toBe(true);
            throw new Error('NotFound');
        });

        await poll();

        expect(transport.pickupEnvelope).toHaveBeenCalled();
    });

    test('is discarded when its sender is not a member of that group', async () => {
        const { stranger, messageFor, deliver, poll, join, keptCount, joinedGroupTexts } = await clientWithAnInvitation();
        await deliver(messageFor(stranger, INVITED_GROUP_ID, 'from a stranger'));
        join();

        await poll();

        expect(joinedGroupTexts()).toEqual([]);
        expect(keptCount()).toBe(0);
    });

    test('is forgotten when the invitation was declined instead', async () => {
        const { creator, messageFor, deliver, poll, keptCount, joinedGroupTexts } = await clientWithAnInvitation();
        await deliver(messageFor(creator, INVITED_GROUP_ID, 'sent before I declined'));
        store().set('group-invites', { version: 1, pending: [], answered: [], sent: [] });

        await poll();

        expect(keptCount()).toBe(0);
        expect(joinedGroupTexts()).toEqual([]);
    });
});

describe('group mail for a group this client is neither in nor invited to', () => {
    test('is said to be for a group not joined', async () => {
        const { stranger, messageFor, deliver } = await clientWithAnInvitation();

        await deliver(messageFor(stranger, UNKNOWN_GROUP_ID, 'for nobody here'));

        expect(screen.getByRole('alert')).toHaveTextContent(
            'A message arrived for a group this device has not joined. It was not read.',
        );
    });

    test('is not shown or stored', async () => {
        const { stranger, messageFor, deliver } = await clientWithAnInvitation();

        await deliver(messageFor(stranger, UNKNOWN_GROUP_ID, 'for nobody here'));

        expect(screen.queryByText('for nobody here')).not.toBeInTheDocument();
        expect(store().has(`group-messages:${UNKNOWN_GROUP_ID}`)).toBe(false);
    });

    test('is not called tampering', async () => {
        const { stranger, messageFor, deliver } = await clientWithAnInvitation();

        await deliver(messageFor(stranger, UNKNOWN_GROUP_ID, 'for nobody here'));

        expect(screen.getByRole('alert')).not.toHaveTextContent(/tampered|not from a member/i);
    });

    test('stops being said once a message for the open group arrives', async () => {
        const { openMember, stranger, messageFor, deliver } = await clientWithAnInvitation();
        const openGroupId = (store().get('group-index') as { activeId: string }).activeId;
        await deliver(messageFor(stranger, UNKNOWN_GROUP_ID, 'for nobody here'));

        await deliver(messageFor(openMember, openGroupId, 'for the open group'));

        expect(screen.queryByRole('alert')).not.toBeInTheDocument();
    });
});

describe('group mail for an invited group when too much is already waiting', () => {
    test('is dropped without a notice', async () => {
        const { creator, messageFor, deliver, keptCount } = await clientWithAnInvitation();
        store().set('group-held-mail', {
            version: 1,
            held: Array.from({ length: 32 }, (_, i) => ({ groupId: INVITED_GROUP_ID, envelope: btoa(String(i)) })),
        });

        await deliver(messageFor(creator, INVITED_GROUP_ID, 'one too many'));

        expect(keptCount()).toBe(32);
        expect(screen.queryByRole('alert')).not.toBeInTheDocument();
    });
});
