/** @vitest-environment jsdom */
//
// A member leaving, seen from the creator's group view: the creator's client
// takes out whoever told it they left, and that removal is what sends the
// others the new member list.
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
import { loadInviteState, saveInviteState } from '../src/group_invites';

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

const receive = (gate: Gate, control: GroupControl, senderKey: Uint8Array) =>
    receiveGroupControl({ gate: gate as never, selfRecipientId: SELF, control, senderKey, now: NOW });

const storedGroupId = (gate: Gate) => (gate.records.get('session/group-index') as { activeId: string }).activeId;

const sentInvites = (gate: Gate) => loadInviteState(gate as never).then((state) => state.sent);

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

/**
 * This client's view of a group it created with BOB and CAROL in it, once
 * both invitations and the member lists that go with them are out.
 */
async function viewOfOwnGroup() {
    const gate = makeGate();
    const control = makeControlTransport();
    const view = render(groupView(gate, 0, control));
    await createGroup();
    await addPeer(BOB);
    await addPeer(CAROL);
    await waitFor(async () => expect(await sentInvites(gate)).toHaveLength(2));
    await waitFor(() => expect(control.sent.filter((sent) => sent.control?.type === 'members')).not.toEqual([]));
    const groupId = storedGroupId(gate);
    const inviteIdOf = async (recipientId: string) =>
        (await sentInvites(gate)).find((sent) => sent.recipientId === recipientId)!.inviteId;
    /** `senderKey` tells this client that the person invited with `inviteId` left. */
    const leaves = (inviteId: string, senderKey: Uint8Array) =>
        receive(gate, { type: 'leave', groupId, inviteId }, senderKey);
    let token = 0;
    /** What the app does after a control message changed the store. */
    const refresh = () => {
        token += 1;
        view.rerender(groupView(gate, token, control));
    };
    control.sent.length = 0;
    return { gate, control, view, groupId, inviteIdOf, leaves, refresh };
}

const listsSent = (control: ControlTransport) =>
    control.sent
        .filter((sent) => sent.control?.type === 'members')
        .map((sent) => ({ to: sent.recipientId, members: (sent.control as { members: string[] }).members }));

describe("the creator's view when a member leaves", () => {
    test('takes the member out of the group', async () => {
        const { inviteIdOf, leaves, refresh } = await viewOfOwnGroup();

        await leaves(await inviteIdOf(BOB), BOB_KEY);
        refresh();

        await waitFor(() => expect(screen.queryByTestId(`member-${BOB}`)).not.toBeInTheDocument());
        expect(screen.getByTestId(`member-${CAROL}`)).toBeInTheDocument();
    });

    test('sends the member list without them to the members who remain, and to them', async () => {
        const { control, inviteIdOf, leaves, refresh } = await viewOfOwnGroup();

        await leaves(await inviteIdOf(BOB), BOB_KEY);
        refresh();

        await waitFor(() => expect(listsSent(control)).toHaveLength(2));
        expect(listsSent(control)).toEqual(
            expect.arrayContaining([
                { to: CAROL, members: [SELF, CAROL] },
                { to: BOB, members: [SELF, CAROL] },
            ]),
        );
    });

    test('takes out a member still shown as invited', async () => {
        const { gate, inviteIdOf, leaves, refresh } = await viewOfOwnGroup();
        expect((await sentInvites(gate)).map((sent) => sent.status)).toEqual(['invited', 'invited']);

        await leaves(await inviteIdOf(CAROL), CAROL_KEY);
        refresh();

        await waitFor(() => expect(screen.queryByTestId(`member-${CAROL}`)).not.toBeInTheDocument());
    });

    test('forgets the invitation the leave came for', async () => {
        const { gate, inviteIdOf, leaves, refresh } = await viewOfOwnGroup();

        await leaves(await inviteIdOf(BOB), BOB_KEY);
        refresh();

        await waitFor(async () =>
            expect((await sentInvites(gate)).map((sent) => sent.recipientId)).toEqual([CAROL]),
        );
    });

    test('takes out everyone who left', async () => {
        const { inviteIdOf, leaves, refresh } = await viewOfOwnGroup();

        await leaves(await inviteIdOf(BOB), BOB_KEY);
        await leaves(await inviteIdOf(CAROL), CAROL_KEY);
        refresh();

        await waitFor(() => expect(screen.queryByTestId(`member-${BOB}`)).not.toBeInTheDocument());
        await waitFor(() => expect(screen.queryByTestId(`member-${CAROL}`)).not.toBeInTheDocument());
    });

    test('takes the member out when the group is opened after the leave arrived', async () => {
        const { gate, control, view, inviteIdOf, leaves } = await viewOfOwnGroup();
        view.unmount();
        await leaves(await inviteIdOf(BOB), BOB_KEY);

        render(groupView(gate, 0, control));

        await screen.findByTestId(`member-${CAROL}`);
        await waitFor(() => expect(screen.queryByTestId(`member-${BOB}`)).not.toBeInTheDocument());
        await waitFor(() => expect(listsSent(control)).toHaveLength(2));
    });

    test('keeps a member who is added back afterwards', async () => {
        const { gate, inviteIdOf, leaves, refresh } = await viewOfOwnGroup();
        await leaves(await inviteIdOf(BOB), BOB_KEY);
        refresh();
        fireEvent.click(await screen.findByTestId(`add-peer-${BOB}`));
        await screen.findByTestId(`member-${BOB}`);
        await waitFor(async () =>
            expect((await sentInvites(gate)).find((sent) => sent.recipientId === BOB)?.status).toBe('invited'),
        );

        refresh();

        await new Promise((resolve) => setTimeout(resolve, 50));
        expect(screen.getByTestId(`member-${BOB}`)).toBeInTheDocument();
    });
});

describe("the creator's view when a leave cannot be believed", () => {
    test('keeps the member when someone else sends their invite ID', async () => {
        const { control, inviteIdOf, leaves, refresh } = await viewOfOwnGroup();

        await leaves(await inviteIdOf(BOB), CAROL_KEY);
        refresh();

        await new Promise((resolve) => setTimeout(resolve, 50));
        expect(screen.getByTestId(`member-${BOB}`)).toBeInTheDocument();
        expect(listsSent(control)).toEqual([]);
    });

    test('keeps the member for an invite ID this client never sent', async () => {
        const { control, leaves, refresh } = await viewOfOwnGroup();

        await leaves('ee'.repeat(16), BOB_KEY);
        refresh();

        await new Promise((resolve) => setTimeout(resolve, 50));
        expect(screen.getByTestId(`member-${BOB}`)).toBeInTheDocument();
        expect(listsSent(control)).toEqual([]);
    });

    test('keeps a member whose leave is for another group', async () => {
        const { gate, control, refresh } = await viewOfOwnGroup();
        const state = await loadInviteState(gate as never);
        await saveInviteState(gate as never, {
            ...state,
            sent: [...state.sent, { groupId: 'ee'.repeat(16), recipientId: BOB, inviteId: 'dd'.repeat(16), status: 'left' }],
        });

        refresh();

        await new Promise((resolve) => setTimeout(resolve, 50));
        expect(screen.getByTestId(`member-${BOB}`)).toBeInTheDocument();
        expect(listsSent(control)).toEqual([]);
    });

    test('keeps a member added back when the leave could not be forgotten', async () => {
        const { gate, inviteIdOf, leaves, refresh } = await viewOfOwnGroup();
        await leaves(await inviteIdOf(BOB), BOB_KEY);
        // From here the invitations cannot be written: the leave stays recorded.
        const put = gate.put;
        gate.put = async (store: string, id: string, value: unknown) => {
            if (id === 'group-invites') throw new Error('disk full');
            await put(store, id, value);
        };
        refresh();
        fireEvent.click(await screen.findByTestId(`add-peer-${BOB}`));
        await screen.findByTestId(`member-${BOB}`);

        refresh();

        await new Promise((resolve) => setTimeout(resolve, 50));
        expect(screen.getByTestId(`member-${BOB}`)).toBeInTheDocument();
        expect((await sentInvites(gate)).find((sent) => sent.recipientId === BOB)?.status).toBe('left');
    });

    test('keeps everyone when nobody left', async () => {
        const { control, refresh } = await viewOfOwnGroup();

        refresh();

        await new Promise((resolve) => setTimeout(resolve, 50));
        expect(screen.getByTestId(`member-${BOB}`)).toBeInTheDocument();
        expect(screen.getByTestId(`member-${CAROL}`)).toBeInTheDocument();
        expect(listsSent(control)).toEqual([]);
    });
});
