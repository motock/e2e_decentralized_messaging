/** @vitest-environment jsdom */
//
// The creator's member list in the group view: a member's view adds and
// removes people as the creator's newer lists arrive, and the creator's view
// sends the list to the people already in the group when someone is added.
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
import { decodeGroupControl, type GroupControl } from '../src/group_control';
import { receiveGroupControl } from '../src/group_control_inbox';
import { joinInvitedGroup } from '../src/group_invite_answer';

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
const CAROL_KEY = key(0x63);
const CAROL = idOf(CAROL_KEY);
const CREATOR_KEY = key(0x41);
const CREATOR = idOf(CREATOR_KEY);
const hex = (bytes: Uint8Array) => Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join('');
const SALT = '0f'.repeat(16);
/** The ID the stand-in derivation gives a group CREATOR makes with SALT. */
const GROUP_ID = hex(Uint8Array.from({ length: 16 }, () => 0x0f ^ 0x41));
const INVITE_ID = 'ab'.repeat(16);
const NOW = 1_700_000_000_000;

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

/** The connection control messages go out on; records what it is sent. */
function makeControlTransport() {
    const sent: { recipientId: string; control: GroupControl | null }[] = [];
    return {
        sent,
        lookupPrekey: vi.fn(async (recipientId: string) => keyOf(recipientId)),
        sendEnvelope: vi.fn(async (recipientId: string, envelope: Uint8Array) => {
            sent.push({ recipientId, control: decodeGroupControl(envelope) });
        }),
    };
}

type ControlTransport = ReturnType<typeof makeControlTransport>;

// One object for every render: a new identity would make the view load the
// group from the store again, which is not what these tests are about.
const identity = { public_bytes: () => SELF_KEY } as never;

const groupView = (gate: Gate, refreshToken = 0, control?: ControlTransport) => (
    <GroupConversation
        transport={transport}
        storageGate={gate as never}
        identity={identity}
        selfRecipientId={SELF}
        controlTransport={control}
        inviteRefreshToken={refreshToken}
    />
);

const receive = (gate: Gate, control: GroupControl, senderKey = CREATOR_KEY) =>
    receiveGroupControl({ gate: gate as never, selfRecipientId: SELF, control, senderKey, now: NOW });

/** A gate in which this client joined CREATOR's group, whose members were CREATOR, BOB and this client. */
async function gateAfterJoining() {
    const gate = makeGate();
    await receive(gate, {
        type: 'invite',
        groupId: GROUP_ID,
        salt: SALT,
        inviteId: INVITE_ID,
        revision: 1,
        name: 'Book club',
        members: [CREATOR, BOB, SELF],
    });
    await joinInvitedGroup({
        gate: gate as never,
        identity: {} as never,
        selfRecipientId: SELF,
        groupId: GROUP_ID,
        inviteId: INVITE_ID,
        transport: makeControlTransport(),
    });
    return gate;
}

/** Have this client receive the creator's list `members` at `revision`. */
const receiveList = (gate: Gate, revision: number, members: string[], senderKey = CREATOR_KEY) =>
    receive(gate, { type: 'members', groupId: GROUP_ID, revision, members }, senderKey);

const storedMemberIds = (gate: Gate) =>
    (gate.records.get(`session/group-state:${GROUP_ID}`) as { members: { recipientId: string }[] }).members.map(
        (member) => member.recipientId,
    );

/** Create a group in the rendered view. */
async function createGroup() {
    fireEvent.click(await screen.findByTestId('create-group-button'));
    await screen.findByTestId('group-peer-id-input');
}

/** Add `recipientId` in the rendered view and wait until they are a member. */
async function addPeer(recipientId: string) {
    fireEvent.change(screen.getByTestId('group-peer-id-input'), { target: { value: recipientId } });
    fireEvent.click(screen.getByTestId('add-peer-button'));
    await screen.findByTestId(`member-${recipientId}`);
}

const membersSent = (control: ControlTransport) => control.sent.filter((sent) => sent.control?.type === 'members');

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

describe("a member's view of the creator's list", () => {
    test('adds a person the creator added later', async () => {
        const gate = await gateAfterJoining();
        const { rerender } = render(groupView(gate, 0));
        await screen.findByTestId(`member-${BOB}`);
        await receiveList(gate, 2, [CREATOR, BOB, SELF, CAROL]);

        rerender(groupView(gate, 1));

        expect(await screen.findByTestId(`member-${CAROL}`)).toBeInTheDocument();
    });

    test('adds that person to the group keys under the key their ID is', async () => {
        const gate = await gateAfterJoining();
        const { rerender } = render(groupView(gate, 0));
        await screen.findByTestId(`member-${BOB}`);
        mocks.group_add_member.mockClear();
        await receiveList(gate, 2, [CREATOR, BOB, SELF, CAROL]);

        rerender(groupView(gate, 1));

        await screen.findByTestId(`member-${CAROL}`);
        expect(mocks.group_add_member.mock.calls.map(([, memberKey]) => Array.from(memberKey))).toEqual([
            Array.from(CAROL_KEY),
        ]);
    });

    test('stores the group with the added person', async () => {
        const gate = await gateAfterJoining();
        const { rerender } = render(groupView(gate, 0));
        await screen.findByTestId(`member-${BOB}`);
        await receiveList(gate, 2, [CREATOR, BOB, SELF, CAROL]);

        rerender(groupView(gate, 1));

        await waitFor(() => expect(storedMemberIds(gate)).toEqual([CREATOR, BOB, CAROL]));
    });

    test('applies a list that arrived while the group was closed', async () => {
        const gate = await gateAfterJoining();
        await receiveList(gate, 2, [CREATOR, BOB, SELF, CAROL]);

        render(groupView(gate, 0));

        expect(await screen.findByTestId(`member-${CAROL}`)).toBeInTheDocument();
    });

    test('removes a person the creator removed, from the view and from the group keys', async () => {
        const gate = await gateAfterJoining();
        const { rerender } = render(groupView(gate, 0));
        await screen.findByTestId(`member-${BOB}`);
        await receiveList(gate, 2, [CREATOR, SELF]);

        rerender(groupView(gate, 1));

        await waitFor(() => expect(screen.queryByTestId(`member-${BOB}`)).not.toBeInTheDocument());
        expect(mocks.group_remove_member.mock.calls.map(([, memberKey]) => Array.from(memberKey))).toEqual([
            Array.from(BOB_KEY),
        ]);
        expect(screen.getByTestId(`member-${CREATOR}`)).toBeInTheDocument();
    });

    test('does not offer a removed person to be added back', async () => {
        const gate = await gateAfterJoining();
        const { rerender } = render(groupView(gate, 0));
        await screen.findByTestId(`member-${BOB}`);
        await receiveList(gate, 2, [CREATOR, SELF]);

        rerender(groupView(gate, 1));

        await waitFor(() => expect(screen.queryByTestId(`member-${BOB}`)).not.toBeInTheDocument());
        expect(screen.queryByTestId(`add-peer-${BOB}`)).not.toBeInTheDocument();
    });

    test('changes nothing for a list sent by a member who is not the creator', async () => {
        const gate = await gateAfterJoining();
        const { rerender } = render(groupView(gate, 0));
        await screen.findByTestId(`member-${BOB}`);
        await receiveList(gate, 2, [CREATOR, BOB, SELF, CAROL], BOB_KEY);

        rerender(groupView(gate, 1));

        await new Promise((resolve) => setTimeout(resolve, 50));
        expect(screen.queryByTestId(`member-${CAROL}`)).not.toBeInTheDocument();
        expect(storedMemberIds(gate)).toEqual([CREATOR, BOB]);
    });

    test('changes nothing for a list that no longer names this client', async () => {
        const gate = await gateAfterJoining();
        const { rerender } = render(groupView(gate, 0));
        await screen.findByTestId(`member-${BOB}`);
        await receiveList(gate, 2, [CREATOR, CAROL]);

        rerender(groupView(gate, 1));

        await new Promise((resolve) => setTimeout(resolve, 50));
        expect(screen.getByTestId(`member-${BOB}`)).toBeInTheDocument();
        expect(screen.queryByTestId(`member-${CAROL}`)).not.toBeInTheDocument();
    });

    test('keeps the members it has when the stored list cannot be read', async () => {
        const gate = await gateAfterJoining();
        await receiveList(gate, 2, [CREATOR, BOB, SELF, CAROL]);
        const get = gate.get;
        gate.get = async (store: string, id: string) => {
            if (id.startsWith('group-members:')) throw new Error('unreadable');
            return get(store, id);
        };

        render(groupView(gate, 0));

        expect(await screen.findByTestId(`member-${BOB}`)).toBeInTheDocument();
        expect(screen.queryByTestId(`member-${CAROL}`)).not.toBeInTheDocument();
    });
});

describe("the creator's view when a person is added", () => {
    test('sends the people already in the group the new list at the revision of the invitation', async () => {
        const gate = makeGate();
        const control = makeControlTransport();
        render(groupView(gate, 0, control));
        await createGroup();
        await addPeer(BOB);

        await addPeer(CAROL);

        await waitFor(() => expect(membersSent(control)).toHaveLength(1));
        const invite = control.sent.find((sent) => sent.recipientId === CAROL)?.control as { revision: number };
        expect(membersSent(control)[0]).toMatchObject({
            recipientId: BOB,
            control: { type: 'members', revision: invite.revision, members: [SELF, BOB, CAROL] },
        });
    });

    test('sends no list when there is nobody else to tell', async () => {
        const gate = makeGate();
        const control = makeControlTransport();
        render(groupView(gate, 0, control));
        await createGroup();

        await addPeer(BOB);

        await waitFor(() => expect(control.sent).toHaveLength(1));
        expect(control.sent[0]).toMatchObject({ recipientId: BOB, control: { type: 'invite' } });
    });

    test('sends no list from a member who is not the creator', async () => {
        const gate = await gateAfterJoining();
        const control = makeControlTransport();
        render(groupView(gate, 0, control));
        await screen.findByTestId(`member-${BOB}`);

        await addPeer(CAROL);

        await new Promise((resolve) => setTimeout(resolve, 50));
        expect(control.sent).toEqual([]);
    });

    test('says so when a member could not be told, and keeps the added person', async () => {
        const gate = makeGate();
        const control = makeControlTransport();
        render(groupView(gate, 0, control));
        await createGroup();
        await addPeer(BOB);
        control.sendEnvelope.mockImplementation(async (recipientId: string) => {
            if (recipientId === BOB) throw new Error('relay refused');
        });

        await addPeer(CAROL);

        expect(await screen.findByRole('alert')).toHaveTextContent(
            'Added, but some members could not be told. They will learn of it with the next change.',
        );
        expect(screen.getByTestId(`member-${CAROL}`)).toBeInTheDocument();
    });
});

describe("the creator's view when a person is removed", () => {
    test('sends the remaining members and the removed person the list without them, at a new revision', async () => {
        const gate = makeGate();
        const control = makeControlTransport();
        render(groupView(gate, 0, control));
        await createGroup();
        await addPeer(BOB);
        await addPeer(CAROL);
        await waitFor(() => expect(membersSent(control)).toHaveLength(1));
        const invite = control.sent.find((sent) => sent.recipientId === CAROL)?.control as { revision: number };

        fireEvent.click(screen.getByTestId(`remove-peer-${CAROL}`));

        await waitFor(() => expect(membersSent(control)).toHaveLength(3));
        expect(membersSent(control).slice(1)).toMatchObject([
            { recipientId: BOB, control: { revision: invite.revision + 1, members: [SELF, BOB] } },
            { recipientId: CAROL, control: { revision: invite.revision + 1, members: [SELF, BOB] } },
        ]);
    });

    test('gives a removal and the invitation that follows it different revisions', async () => {
        const gate = makeGate();
        const control = makeControlTransport();
        render(groupView(gate, 0, control));
        await createGroup();
        await addPeer(BOB);
        await waitFor(() => expect(control.sent).toHaveLength(1));

        fireEvent.click(screen.getByTestId(`remove-peer-${BOB}`));
        fireEvent.click(await screen.findByTestId(`add-peer-${BOB}`));

        await waitFor(() => expect(control.sent).toHaveLength(3));
        expect(control.sent.map((sent) => sent.control)).toMatchObject([
            { type: 'invite', revision: 1 },
            { type: 'members', revision: 2, members: [SELF] },
            { type: 'invite', revision: 3, members: [SELF, BOB] },
        ]);
    });

    test('sends no list from a member who is not the creator', async () => {
        const gate = await gateAfterJoining();
        const control = makeControlTransport();
        render(groupView(gate, 0, control));

        fireEvent.click(await screen.findByTestId(`remove-peer-${BOB}`));

        await waitFor(() => expect(screen.queryByTestId(`member-${BOB}`)).not.toBeInTheDocument());
        await new Promise((resolve) => setTimeout(resolve, 50));
        expect(control.sent).toEqual([]);
    });

    test('says so when someone could not be told, and keeps the person removed', async () => {
        const gate = makeGate();
        const control = makeControlTransport();
        render(groupView(gate, 0, control));
        await createGroup();
        await addPeer(BOB);
        await addPeer(CAROL);
        await waitFor(() => expect(membersSent(control)).toHaveLength(1));
        control.sendEnvelope.mockImplementation(async (recipientId: string) => {
            if (recipientId === BOB) throw new Error('relay refused');
        });

        fireEvent.click(screen.getByTestId(`remove-peer-${CAROL}`));

        expect(await screen.findByRole('alert')).toHaveTextContent(
            'Removed, but some people could not be told. They will learn of it with the next change.',
        );
        expect(screen.queryByTestId(`member-${CAROL}`)).not.toBeInTheDocument();
    });

    test('removes a person with no error when there is no connection to tell anyone on', async () => {
        const gate = makeGate();
        render(groupView(gate, 0));
        await createGroup();
        await addPeer(BOB);

        fireEvent.click(screen.getByTestId(`remove-peer-${BOB}`));

        await waitFor(() => expect(screen.queryByTestId(`member-${BOB}`)).not.toBeInTheDocument());
        expect(screen.queryByRole('alert')).not.toBeInTheDocument();
    });
});

describe("a member's view after the creator removed them", () => {
    /** The view of a joined group whose creator then published a list without this client. */
    async function viewAfterRemoval() {
        const gate = await gateAfterJoining();
        const view = render(groupView(gate, 0));
        await screen.findByTestId(`member-${BOB}`);
        await receiveList(gate, 2, [CREATOR, BOB]);
        view.rerender(groupView(gate, 1));
        await screen.findByTestId('group-removed-notice');
        return { gate, view };
    }

    test('says the creator removed them', async () => {
        await viewAfterRemoval();

        expect(screen.getByTestId('group-removed-notice')).toHaveTextContent(
            'The creator of this group removed you from it.',
        );
    });

    test('offers no way to send a message', async () => {
        await viewAfterRemoval();

        expect(screen.queryByTestId('group-message-input')).not.toBeInTheDocument();
        expect(screen.queryByTestId('group-send-button')).not.toBeInTheDocument();
    });

    test('offers no way to add or remove a member', async () => {
        await viewAfterRemoval();

        expect(screen.queryByTestId('group-peer-id-input')).not.toBeInTheDocument();
        expect(screen.queryByTestId(`remove-peer-${BOB}`)).not.toBeInTheDocument();
    });

    test('still shows the members it knew', async () => {
        await viewAfterRemoval();

        expect(screen.getByTestId(`member-${BOB}`)).toBeInTheDocument();
        expect(screen.getByTestId(`member-${CREATOR}`)).toBeInTheDocument();
    });

    test('says so when the group is opened after the list arrived', async () => {
        const gate = await gateAfterJoining();
        await receiveList(gate, 2, [CREATOR, BOB]);

        render(groupView(gate, 0));

        expect(await screen.findByTestId('group-removed-notice')).toBeInTheDocument();
    });

    test('shows no notice and keeps the composer for a list that names them', async () => {
        const gate = await gateAfterJoining();
        await receiveList(gate, 2, [CREATOR, BOB, SELF, CAROL]);

        render(groupView(gate, 0));

        await screen.findByTestId(`member-${CAROL}`);
        expect(screen.queryByTestId('group-removed-notice')).not.toBeInTheDocument();
        expect(screen.getByTestId('group-message-input')).toBeInTheDocument();
    });

    test('shows no notice for a list without them that the creator did not send', async () => {
        const gate = await gateAfterJoining();
        await receiveList(gate, 2, [CREATOR, BOB], BOB_KEY);

        render(groupView(gate, 0));

        await screen.findByTestId(`member-${BOB}`);
        await new Promise((resolve) => setTimeout(resolve, 50));
        expect(screen.queryByTestId('group-removed-notice')).not.toBeInTheDocument();
    });

    test('shows no notice in the group of the creator', async () => {
        const gate = makeGate();
        const control = makeControlTransport();
        render(groupView(gate, 0, control));
        await createGroup();
        await addPeer(BOB);

        fireEvent.click(screen.getByTestId(`remove-peer-${BOB}`));

        await waitFor(() => expect(membersSent(control)).toHaveLength(1));
        expect(screen.queryByTestId('group-removed-notice')).not.toBeInTheDocument();
    });
});
