/** @vitest-environment jsdom */
//
// Leaving a group in the group view: a member of someone else's group is
// offered a way out, asked once to confirm, and afterwards keeps what they
// received with nothing that writes to the group.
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

const receiveList = (gate: Gate, revision: number, members: string[]) =>
    receive(gate, { type: 'members', groupId: GROUP_ID, revision, members });

const storedGroupId = (gate: Gate) => (gate.records.get('session/group-index') as { activeId: string }).activeId;

const leftRecord = (gate: Gate) => gate.records.get(`session/group-left:${GROUP_ID}`);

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

/** The view of a joined group, with the connection its control messages go out on. */
async function viewOfJoinedGroup(control: ControlTransport | undefined = makeControlTransport()) {
    const gate = await gateAfterJoining();
    const view = render(groupView(gate, 0, control));
    await screen.findByTestId(`member-${BOB}`);
    return { gate, view, control };
}

/** Press Leave group and confirm, and wait for the notice. */
async function leaveInView() {
    fireEvent.click(await screen.findByTestId('leave-group-button'));
    fireEvent.click(screen.getByTestId('confirm-leave-button'));
    await screen.findByTestId('group-left-notice');
}

describe('the way out of a group', () => {
    test("is offered to a member of someone else's group", async () => {
        await viewOfJoinedGroup();

        expect(await screen.findByTestId('leave-group-button')).toBeInTheDocument();
    });

    test('is not offered to the creator of the group', async () => {
        const gate = makeGate();
        const control = makeControlTransport();
        const view = render(groupView(gate, 0, control));
        await createGroup();
        await addPeer(BOB);
        // Inviting someone is what stores where the group came from.
        await waitFor(() => expect(control.sent.some((sent) => sent.control?.type === 'invite')).toBe(true));
        expect(gate.records.get(`session/group-origin:${storedGroupId(gate)}`)).toMatchObject({ creatorId: SELF });

        view.rerender(groupView(gate, 1, control));

        await new Promise((resolve) => setTimeout(resolve, 50));
        expect(screen.queryByTestId('leave-group-button')).not.toBeInTheDocument();
    });

    test('is not offered when the creator could not be told at all', async () => {
        const gate = await gateAfterJoining();
        render(groupView(gate, 0));
        await screen.findByTestId(`member-${BOB}`);

        await new Promise((resolve) => setTimeout(resolve, 50));
        expect(screen.queryByTestId('leave-group-button')).not.toBeInTheDocument();
    });

    test('is not offered to a member the creator removed', async () => {
        const gate = await gateAfterJoining();
        await receiveList(gate, 2, [CREATOR, BOB]);
        render(groupView(gate, 0, makeControlTransport()));

        await screen.findByTestId('group-removed-notice');
        await new Promise((resolve) => setTimeout(resolve, 50));
        expect(screen.queryByTestId('leave-group-button')).not.toBeInTheDocument();
    });

    test('asks before leaving, and sends nothing until answered', async () => {
        const { gate, control } = await viewOfJoinedGroup();

        fireEvent.click(await screen.findByTestId('leave-group-button'));

        expect(screen.getByTestId('confirm-leave-button')).toBeInTheDocument();
        expect(control!.sent).toEqual([]);
        expect(leftRecord(gate)).toBeUndefined();
    });

    test('leaves nothing changed when the answer is Cancel', async () => {
        const { gate, control } = await viewOfJoinedGroup();
        fireEvent.click(await screen.findByTestId('leave-group-button'));

        fireEvent.click(screen.getByTestId('cancel-leave-button'));

        expect(screen.getByTestId('leave-group-button')).toBeInTheDocument();
        expect(screen.getByTestId('group-message-input')).toBeInTheDocument();
        expect(control!.sent).toEqual([]);
        expect(leftRecord(gate)).toBeUndefined();
    });
});

describe("a member's view after leaving", () => {
    test('tells the creator they left', async () => {
        const { control } = await viewOfJoinedGroup();

        await leaveInView();

        expect(control!.sent).toEqual([
            { recipientId: CREATOR, control: { type: 'leave', groupId: GROUP_ID, inviteId: INVITE_ID } },
        ]);
    });

    test('says they left', async () => {
        await viewOfJoinedGroup();

        await leaveInView();

        expect(screen.getByTestId('group-left-notice')).toHaveTextContent('You left this group.');
        expect(screen.queryByTestId('tell-creator-button')).not.toBeInTheDocument();
    });

    test('offers no way to send a message', async () => {
        await viewOfJoinedGroup();

        await leaveInView();

        expect(screen.queryByTestId('group-message-input')).not.toBeInTheDocument();
        expect(screen.queryByTestId('group-send-button')).not.toBeInTheDocument();
    });

    test('offers no way to add or remove a member, or to leave again', async () => {
        await viewOfJoinedGroup();

        await leaveInView();

        expect(screen.queryByTestId('group-peer-id-input')).not.toBeInTheDocument();
        expect(screen.queryByTestId(`remove-peer-${BOB}`)).not.toBeInTheDocument();
        expect(screen.queryByTestId('leave-group-button')).not.toBeInTheDocument();
    });

    test('still shows the members it knew', async () => {
        await viewOfJoinedGroup();

        await leaveInView();

        expect(screen.getByTestId(`member-${BOB}`)).toBeInTheDocument();
        expect(screen.getByTestId(`member-${CREATOR}`)).toBeInTheDocument();
    });

    test('says so when the group is opened again later', async () => {
        const { gate, view } = await viewOfJoinedGroup();
        await leaveInView();
        view.unmount();

        render(groupView(gate, 0, makeControlTransport()));

        expect(await screen.findByTestId('group-left-notice')).toBeInTheDocument();
        expect(screen.queryByTestId('group-message-input')).not.toBeInTheDocument();
    });

    test('says they left, not that they were removed, once the creator publishes the list without them', async () => {
        const { gate, view, control } = await viewOfJoinedGroup();
        await leaveInView();

        await receiveList(gate, 2, [CREATOR, BOB]);
        view.rerender(groupView(gate, 1, control));

        await waitFor(() => expect(screen.getByTestId('group-left-notice')).toBeInTheDocument());
        expect(screen.queryByTestId('group-removed-notice')).not.toBeInTheDocument();
    });
});

describe('leaving when the creator cannot be reached', () => {
    /** A connection that fails `failures` times before it works. */
    function flakyControl(failures: number) {
        const control = makeControlTransport();
        for (let i = 0; i < failures; i += 1) control.sendEnvelope.mockRejectedValueOnce(new Error('offline'));
        return control;
    }

    test('has left all the same, and says the creator was not told', async () => {
        const { gate } = await viewOfJoinedGroup(flakyControl(1));

        await leaveInView();

        expect(screen.getByTestId('group-left-notice')).toHaveTextContent('The creator could not be told');
        expect(screen.queryByTestId('group-message-input')).not.toBeInTheDocument();
        expect(leftRecord(gate)).toMatchObject({ isCreatorTold: false });
    });

    test('tells the creator when asked to try again', async () => {
        const { control } = await viewOfJoinedGroup(flakyControl(1));
        await leaveInView();

        fireEvent.click(screen.getByTestId('tell-creator-button'));

        await waitFor(() => expect(screen.queryByTestId('tell-creator-button')).not.toBeInTheDocument());
        expect(control!.sent).toEqual([
            { recipientId: CREATOR, control: { type: 'leave', groupId: GROUP_ID, inviteId: INVITE_ID } },
        ]);
        expect(screen.getByTestId('group-left-notice')).toBeInTheDocument();
    });

    test('keeps offering to try again while it still fails', async () => {
        await viewOfJoinedGroup(flakyControl(2));
        await leaveInView();

        fireEvent.click(screen.getByTestId('tell-creator-button'));

        await waitFor(() => expect(screen.getByTestId('tell-creator-button')).not.toBeDisabled());
        expect(screen.getByTestId('group-left-notice')).toHaveTextContent('The creator could not be told');
    });
});
