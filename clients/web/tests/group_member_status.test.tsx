/** @vitest-environment jsdom */
//
// What the creator of a group sees next to each person they invited: Invited,
// then Joined or Declined once that person's answer has been stored.
//
// The group view, its hook, the group store and the invitation code are the
// real ones over an in-memory stand-in for StorageGate. The core is replaced
// at its boundary: a bundle is its owner's identity key, "sealing" keeps the
// plaintext readable, and the group ID derivation mixes the creator's key
// with the salt.

import '@testing-library/jest-dom';
import { beforeEach, describe, test, expect, vi } from 'vitest';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';

const mocks = vi.hoisted(() => ({
    verify_device_list: vi.fn(),
    group_create: vi.fn(),
    group_add_member: vi.fn(),
    group_remove_member: vi.fn(),
    group_encrypt: vi.fn(),
    group_decrypt: vi.fn(),
    group_to_bytes: vi.fn(),
    group_from_bytes: vi.fn(),
    bundle_identity_key_bytes: vi.fn(),
    seal_for_identity: vi.fn(),
    derive_group_id: vi.fn(),
    establish_session_from_bundle: vi.fn(),
    encrypt_message_sealed: vi.fn(),
}));

vi.mock('../../../core/bindings/wasm/pkg/index.js', () => ({
    ...mocks,
    IdentityHandle: class {},
    GroupHandle: class {},
}));

vi.mock('../src/wasm_init', () => ({ ensureWasmInit: async () => {} }));
vi.mock('../src/storage_key', () => ({ getStorageKey: () => new Uint8Array(32).fill(7) }));
vi.mock('../src/relay_transport', () => ({
    getRelayWsUrl: () => 'ws://relay.test',
    RelayTransport: class {
        sendEnvelope = async () => {};
        lookupPrekey = async () => new Uint8Array();
        pickupEnvelope = async () => {
            throw new Error('NotFound');
        };
    },
}));

import { GroupConversation, type GroupTransport } from '../src/GroupConversation';
import { receiveGroupControl } from '../src/group_control_inbox';
import type { SentInvite } from '../src/group_invites';

/** A 33-byte identity key: the type byte, then `fill` 32 times. */
function key(fill: number): Uint8Array {
    const bytes = new Uint8Array(33).fill(fill);
    bytes[0] = 0x05;
    return bytes;
}

const idOf = (bytes: Uint8Array) => btoa(String.fromCharCode(...bytes));
const keyOf = (recipientId: string) => Uint8Array.from(atob(recipientId), (char) => char.charCodeAt(0));

const SELF_KEY = key(0x11);
const SELF = idOf(SELF_KEY);
const BOB_KEY = key(0x52);
const BOB = idOf(BOB_KEY);
const CAROL = idOf(key(0x63));

/** An in-memory StorageGate stand-in. */
function makeGate() {
    const records = new Map<string, unknown>();
    return {
        records,
        open: async () => {},
        get: async (store: string, id: string) => records.get(`${store}/${id}`) ?? null,
        put: async (store: string, id: string, value: unknown) => {
            records.set(`${store}/${id}`, value);
        },
    };
}

type Gate = ReturnType<typeof makeGate>;

/** A relay that holds a bundle for every key. */
const transport: GroupTransport = {
    lookupPrekey: async (recipientId: string) => keyOf(recipientId),
    sendEnvelope: async () => {},
    pickupEnvelope: async () => {
        throw new Error('NotFound');
    },
};

const controlTransport = { lookupPrekey: transport.lookupPrekey, sendEnvelope: async () => {} };

const groupView = (gate: Gate, inviteRefreshToken = 0, hasControlTransport = true) => (
    <GroupConversation
        transport={transport}
        storageGate={gate as never}
        identity={{ public_bytes: () => SELF_KEY } as never}
        selfRecipientId={SELF}
        controlTransport={hasControlTransport ? controlTransport : undefined}
        inviteRefreshToken={inviteRefreshToken}
    />
);

const sentInvites = (gate: Gate) =>
    ((gate.records.get('session/group-invites') as { sent?: SentInvite[] } | undefined)?.sent ?? []) as SentInvite[];

/** Create a group in the rendered view and add `recipientId` to it. */
async function createGroupWith(recipientId: string) {
    fireEvent.click(await screen.findByTestId('create-group-button'));
    fireEvent.change(await screen.findByTestId('group-peer-id-input'), { target: { value: recipientId } });
    fireEvent.click(screen.getByTestId('add-peer-button'));
    await screen.findByTestId(`member-${recipientId}`);
}

/** Store BOB's answer to the invitation this client sent him. */
async function receiveAnswer(gate: Gate, type: 'join' | 'decline', senderKey = BOB_KEY) {
    const [invite] = sentInvites(gate);
    await receiveGroupControl({
        gate: gate as never,
        selfRecipientId: SELF,
        control: { type, groupId: invite.groupId, inviteId: invite.inviteId },
        senderKey,
        now: 1_700_000_000_000,
    });
}

beforeEach(() => {
    for (const mock of Object.values(mocks)) mock.mockReset();
    mocks.group_create.mockImplementation(() => ({ members: [] }));
    mocks.group_add_member.mockImplementation((group: unknown) => group);
    mocks.group_remove_member.mockImplementation((group: unknown) => group);
    mocks.group_to_bytes.mockReturnValue(new Uint8Array([0x01]));
    mocks.group_from_bytes.mockImplementation(() => ({ members: [] }));
    mocks.bundle_identity_key_bytes.mockImplementation((bundle: Uint8Array) => bundle.slice());
    mocks.derive_group_id.mockImplementation((creatorKey: Uint8Array, salt: Uint8Array) =>
        Uint8Array.from(salt, (byte, i) => byte ^ creatorKey[i + 1]),
    );
    mocks.establish_session_from_bundle.mockImplementation(() => ({}));
    mocks.encrypt_message_sealed.mockImplementation((_session: unknown, plaintext: Uint8Array) => plaintext.slice());
});

describe('the status of each invited member', () => {
    test('a person just added by the creator is shown as invited', async () => {
        const gate = makeGate();
        render(groupView(gate));

        await createGroupWith(BOB);

        expect(await screen.findByTestId(`member-status-${BOB}`)).toHaveTextContent('Invited');
    });

    test('shows joined once the person has joined', async () => {
        const gate = makeGate();
        const { rerender } = render(groupView(gate, 0));
        await createGroupWith(BOB);
        await screen.findByTestId(`member-status-${BOB}`);
        await receiveAnswer(gate, 'join');

        rerender(groupView(gate, 1));

        await waitFor(() => expect(screen.getByTestId(`member-status-${BOB}`)).toHaveTextContent('Joined'));
    });

    test('shows declined once the person has declined', async () => {
        const gate = makeGate();
        const { rerender } = render(groupView(gate, 0));
        await createGroupWith(BOB);
        await screen.findByTestId(`member-status-${BOB}`);
        await receiveAnswer(gate, 'decline');

        rerender(groupView(gate, 1));

        await waitFor(() => expect(screen.getByTestId(`member-status-${BOB}`)).toHaveTextContent('Declined'));
    });

    test('an answer from someone other than the invited person changes nothing', async () => {
        const gate = makeGate();
        const { rerender } = render(groupView(gate, 0));
        await createGroupWith(BOB);
        await screen.findByTestId(`member-status-${BOB}`);
        await receiveAnswer(gate, 'join', keyOf(CAROL));

        rerender(groupView(gate, 1));

        await waitFor(() => expect(sentInvites(gate)[0].status).toBe('invited'));
        expect(screen.getByTestId(`member-status-${BOB}`)).toHaveTextContent('Invited');
    });

    test('shows no status for a person no invitation was sent to', async () => {
        const gate = makeGate();
        render(groupView(gate, 0, false));

        await createGroupWith(BOB);

        expect(sentInvites(gate)).toEqual([]);
        expect(screen.queryByTestId(`member-status-${BOB}`)).not.toBeInTheDocument();
    });

    test('does not show a status recorded for a different group', async () => {
        const gate = makeGate();
        render(groupView(gate));
        await createGroupWith(BOB);
        await screen.findByTestId(`member-status-${BOB}`);
        gate.records.set('session/group-invites', {
            version: 1,
            pending: [],
            answered: [],
            sent: sentInvites(gate).map((invite) => ({ ...invite, groupId: 'f'.repeat(32) })),
        });

        fireEvent.change(screen.getByTestId('group-peer-id-input'), { target: { value: CAROL } });
        fireEvent.click(screen.getByTestId('add-peer-button'));

        expect(await screen.findByTestId(`member-status-${CAROL}`)).toHaveTextContent('Invited');
        expect(screen.queryByTestId(`member-status-${BOB}`)).not.toBeInTheDocument();
    });

    test('keeps showing the member when the stored invitations cannot be read', async () => {
        const gate = makeGate();
        const { rerender } = render(groupView(gate, 0));
        await createGroupWith(BOB);
        await screen.findByTestId(`member-status-${BOB}`);
        const get = gate.get;
        gate.get = async (store: string, id: string) => {
            if (id === 'group-invites') throw new Error('unreadable');
            return get(store, id);
        };

        rerender(groupView(gate, 1));

        await waitFor(() => expect(screen.queryByTestId(`member-status-${BOB}`)).not.toBeInTheDocument());
        expect(screen.getByTestId(`member-${BOB}`)).toBeInTheDocument();
    });
});
