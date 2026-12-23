/** @vitest-environment jsdom */
//
// Group mail for a group that is not the open one. Every group's mail arrives
// in the same mailbox and a pickup removes it from the relay, so the open
// group's view also picks up mail for the other groups this client holds. It
// must keep that mail with the group it names, after the same checks, and
// never show it in the open group.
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
import { frameCiphertext, groupPayloadBytes, signedGroupFrame } from './signed_group_fixture';

type Identity = ReturnType<typeof generate_identity>;

const store = () => (MockStorageGate as unknown as { __store: Map<string, unknown> }).__store;
const idOf = (identity: Identity) => btoa(String.fromCharCode(...identity.public_bytes()));

/** The ID of a second group this client holds but does not have open. */
const CLOSED_GROUP_ID = 'c0c1c2c3c4c5c6c7c8c9cacbcccdcecf';
/** The ID of a group this client does not hold. */
const UNHELD_GROUP_ID = 'ffeeddccbbaa99887766554433221100';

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
 * This client with a group open whose only other member is `openMember`, and a
 * second, closed group in its store whose only other member is `closedMember`.
 */
async function clientWithTwoGroups() {
    const self = generate_identity();
    const selfPublic = self.public_bytes();
    const selfId = idOf(self);
    const openMember = generate_identity();
    const closedMember = generate_identity();
    prekeyBundles[idOf(openMember)] = generate_prekey_bundle(openMember);

    const transport = makeTransport();
    render(<GroupConversation transport={transport} identity={self} selfRecipientId={selfId} />);
    await flush();
    fireEvent.click(screen.getByTestId('create-group-button'));
    await flush();
    fireEvent.change(screen.getByTestId('group-peer-id-input'), { target: { value: idOf(openMember) } });
    fireEvent.click(screen.getByTestId('add-peer-button'));
    await flush();

    // The closed group: listed in the index without becoming the open one,
    // with its member stored the way the view stores a group's members.
    const index = store().get('group-index') as { groups: unknown[]; activeId: string };
    const openGroupId = index.activeId;
    store().set('group-index', {
        ...index,
        groups: [...index.groups, { id: CLOSED_GROUP_ID, name: 'Closed group', createdAt: 1 }],
    });
    store().set(`group-state:${CLOSED_GROUP_ID}`, {
        members: [{ recipientId: idOf(closedMember), publicBytes: Array.from(closedMember.public_bytes()) }],
    });

    /** A message `sender` wrote for `groupId`, addressed to this client. */
    const messageFor = (sender: Identity, groupId: string, text: string, messageId?: string) => {
        const senderGroup = group_add_member(group_create(sender), selfPublic);
        const change = messageId === undefined ? { groupId } : { groupId, messageId };
        return signedGroupFrame(sender, group_encrypt(senderGroup, sender, groupPayloadBytes(sender, text, change)), groupId);
    };
    /** Put `inner` in this client's mailbox, sealed to it, and let one poll run. */
    const deliver = async (inner: Uint8Array) => {
        await transport.sendEnvelope(selfId, seal_for_identity(selfPublic, inner));
        await act(async () => {
            await vi.advanceTimersByTimeAsync(5000);
        });
    };
    const closedGroupMessages = () =>
        ((store().get(`group-messages:${CLOSED_GROUP_ID}`) ?? []) as { plaintext: string; senderId: string }[]);
    return { openMember, closedMember, openGroupId, messageFor, deliver, closedGroupMessages };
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

describe('mail for a group that is not open', () => {
    test('should_store_a_member_message_with_the_group_it_names', async () => {
        const { closedMember, messageFor, deliver, closedGroupMessages } = await clientWithTwoGroups();

        await deliver(messageFor(closedMember, CLOSED_GROUP_ID, 'for the closed group'));

        expect(closedGroupMessages().map((message) => message.plaintext)).toEqual(['for the closed group']);
    });

    test('should_record_who_sent_the_stored_message', async () => {
        const { closedMember, messageFor, deliver, closedGroupMessages } = await clientWithTwoGroups();
        const senderHex = Array.from(closedMember.public_bytes(), (byte) => byte.toString(16).padStart(2, '0')).join('');

        await deliver(messageFor(closedMember, CLOSED_GROUP_ID, 'for the closed group'));

        expect(closedGroupMessages()[0]).toMatchObject({ senderId: senderHex, sentByMe: false });
    });

    test('should_not_show_it_in_the_open_group_or_raise_a_warning', async () => {
        const { closedMember, messageFor, deliver } = await clientWithTwoGroups();

        await deliver(messageFor(closedMember, CLOSED_GROUP_ID, 'for the closed group'));

        expect(screen.queryByText('for the closed group')).not.toBeInTheDocument();
        expect(screen.queryByRole('alert')).not.toBeInTheDocument();
    });

    test('should_keep_messages_already_stored_for_that_group', async () => {
        const { closedMember, messageFor, deliver, closedGroupMessages } = await clientWithTwoGroups();
        await deliver(messageFor(closedMember, CLOSED_GROUP_ID, 'first'));

        await deliver(messageFor(closedMember, CLOSED_GROUP_ID, 'second'));

        expect(closedGroupMessages().map((message) => message.plaintext)).toEqual(['first', 'second']);
    });

    test('should_store_a_message_once_when_it_is_delivered_twice', async () => {
        const { closedMember, messageFor, deliver, closedGroupMessages } = await clientWithTwoGroups();
        const messageId = '0f1e2d3c4b5a69788796a5b4c3d2e1f0';
        await deliver(messageFor(closedMember, CLOSED_GROUP_ID, 'once', messageId));

        await deliver(messageFor(closedMember, CLOSED_GROUP_ID, 'once', messageId));

        expect(closedGroupMessages()).toHaveLength(1);
    });

    test('should_discard_a_message_from_someone_who_is_not_a_member_of_that_group', async () => {
        // A member of the open group is not thereby a member of the closed one.
        const { openMember, messageFor, deliver, closedGroupMessages } = await clientWithTwoGroups();

        await deliver(messageFor(openMember, CLOSED_GROUP_ID, 'from the wrong group'));

        expect(closedGroupMessages()).toEqual([]);
        expect(screen.queryByText('from the wrong group')).not.toBeInTheDocument();
    });

    test('should_discard_a_message_whose_text_names_another_group_than_its_frame', async () => {
        const { closedMember, openGroupId, messageFor, deliver, closedGroupMessages } = await clientWithTwoGroups();
        // Written and encrypted for the open group, then signed for the closed one.
        const written = messageFor(closedMember, openGroupId, 'moved between groups');
        const moved = signedGroupFrame(closedMember, frameCiphertext(written), CLOSED_GROUP_ID);

        await deliver(moved);

        expect(closedGroupMessages()).toEqual([]);
    });

    test('should_still_show_a_message_for_the_open_group', async () => {
        const { openMember, openGroupId, messageFor, deliver } = await clientWithTwoGroups();

        await deliver(messageFor(openMember, openGroupId, 'for the open group'));

        expect(screen.getByText('for the open group')).toBeInTheDocument();
    });

    test('should_store_nothing_for_a_group_this_client_does_not_hold', async () => {
        const { openMember, messageFor, deliver } = await clientWithTwoGroups();

        await deliver(messageFor(openMember, UNHELD_GROUP_ID, 'for nobody here'));

        expect(store().has(`group-messages:${UNHELD_GROUP_ID}`)).toBe(false);
        expect(screen.queryByText('for nobody here')).not.toBeInTheDocument();
    });
});

describe('group mail for a group this client left', () => {
    const LEFT = { version: 1, revision: 1, isCreatorTold: true };

    test('is not kept for a closed group', async () => {
        const { closedMember, messageFor, deliver, closedGroupMessages } = await clientWithTwoGroups();
        store().set(`group-left:${CLOSED_GROUP_ID}`, LEFT);

        await deliver(messageFor(closedMember, CLOSED_GROUP_ID, 'after I left'));

        expect(closedGroupMessages()).toEqual([]);
        expect(screen.queryByText('after I left')).not.toBeInTheDocument();
    });

    test('is not shown in the open group', async () => {
        const { openMember, openGroupId, messageFor, deliver } = await clientWithTwoGroups();
        store().set(`group-left:${openGroupId}`, LEFT);

        await deliver(messageFor(openMember, openGroupId, 'after I left'));

        expect(screen.queryByText('after I left')).not.toBeInTheDocument();
        expect(screen.queryByRole('alert')).not.toBeInTheDocument();
    });

    test('is still shown in the open group when it is another group that was left', async () => {
        const { openMember, openGroupId, messageFor, deliver } = await clientWithTwoGroups();
        store().set(`group-left:${CLOSED_GROUP_ID}`, LEFT);

        await deliver(messageFor(openMember, openGroupId, 'still here'));

        expect(screen.getByText('still here')).toBeInTheDocument();
    });

    test('is still kept for a closed group when the record of leaving is damaged', async () => {
        const { closedMember, messageFor, deliver, closedGroupMessages } = await clientWithTwoGroups();
        store().set(`group-left:${CLOSED_GROUP_ID}`, { version: 1 });

        await deliver(messageFor(closedMember, CLOSED_GROUP_ID, 'kept'));

        expect(closedGroupMessages().map((message) => message.plaintext)).toEqual(['kept']);
    });
});
