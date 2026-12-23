/** @vitest-environment jsdom */
//
// The invitations a client is holding, with Join and Decline, against a real
// (in-memory) store and the real invitation code. The core is replaced at its
// boundary: a bundle is its owner's identity key, "sealing" keeps the
// plaintext readable, and the group ID derivation mixes the creator's key
// with the salt.

import '@testing-library/jest-dom';
import { beforeEach, describe, test, expect, vi } from 'vitest';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import { IDBFactory } from 'fake-indexeddb';

vi.mock('../../../core/bindings/wasm/pkg/index.js', () => ({
    derive_group_id: (creatorKey: Uint8Array, salt: Uint8Array) => {
        if (creatorKey.length !== 33 || salt.length !== 16) throw new Error('BadInput');
        return Uint8Array.from(salt, (byte, i) => byte ^ creatorKey[i + 1]);
    },
    bundle_identity_key_bytes: (bundle: Uint8Array) => bundle.slice(),
    establish_session_from_bundle: () => ({}),
    encrypt_message_sealed: (_session: unknown, plaintext: Uint8Array) => plaintext.slice(),
    IdentityHandle: class {},
}));

import { GroupInvites } from '../src/GroupInvites';
import { decodeGroupControl, type GroupControl } from '../src/group_control';
import { receiveGroupControl } from '../src/group_control_inbox';
import { loadInviteState } from '../src/group_invites';
import { newGroupOrigin } from '../src/group_origin';
import { addGroup, loadGroupIndex } from '../src/group_store';
import { StorageGate } from '../src/storage';

/** A 33-byte identity key: the type byte, then `fill` 32 times. */
function key(fill: number): Uint8Array {
    const bytes = new Uint8Array(33).fill(fill);
    bytes[0] = 0x05;
    return bytes;
}

const idOf = (bytes: Uint8Array) => btoa(String.fromCharCode(...bytes));

const CREATOR_KEY = key(0x21);
const CREATOR = idOf(CREATOR_KEY);
const SELF = idOf(key(0x42));
const OTHER = idOf(key(0x63));
const identity = {} as never;

async function openGate(): Promise<StorageGate> {
    const gate = new StorageGate({ indexedDB: new IDBFactory(), keyBytes: new Uint8Array(32).fill(7) });
    await gate.open();
    return gate;
}

/** A relay that holds a bundle for every key and records what it is sent. */
function makeTransport() {
    const sent: { recipientId: string; control: GroupControl | null }[] = [];
    return {
        sent,
        lookupPrekey: vi.fn(async (recipientId: string) => Uint8Array.from(atob(recipientId), (char) => char.charCodeAt(0))),
        sendEnvelope: vi.fn(async (recipientId: string, envelope: Uint8Array) => {
            sent.push({ recipientId, control: decodeGroupControl(envelope) });
        }),
    };
}

let gate: StorageGate;
let transport: ReturnType<typeof makeTransport>;
let onJoined: ReturnType<typeof vi.fn>;

/** Have this client receive an invitation from CREATOR to a group called `name`; returns the group's ID. */
async function receiveInvite(name: string, inviteId = 'ab'.repeat(16)): Promise<string> {
    const { groupId, origin } = newGroupOrigin(CREATOR);
    await receiveGroupControl({
        gate,
        selfRecipientId: SELF,
        control: { type: 'invite', groupId, salt: origin.salt, inviteId, revision: 1, name, members: [CREATOR, OTHER, SELF] },
        senderKey: CREATOR_KEY,
        now: 1_700_000_000_000,
    });
    return groupId;
}

const renderInvites = (refreshToken = 0) => (
    <GroupInvites
        gate={gate}
        identity={identity}
        selfRecipientId={SELF}
        transport={transport}
        onJoined={onJoined}
        refreshToken={refreshToken}
    />
);

beforeEach(async () => {
    gate = await openGate();
    transport = makeTransport();
    onJoined = vi.fn();
});

describe('GroupInvites', () => {
    test('shows nothing when no invitation is waiting', async () => {
        const { container } = render(renderInvites());

        await waitFor(() => expect(container).toBeEmptyDOMElement());
    });

    test('shows the group name, who invited, and how many people are in it', async () => {
        await receiveInvite('Book club');

        render(renderInvites());

        const item = await screen.findByRole('listitem');
        expect(item).toHaveTextContent('Book club');
        expect(item).toHaveTextContent(`Invited by ${CREATOR}`);
        expect(item).toHaveTextContent('3 people in the group.');
    });

    test('says the person who invited has not been verified', async () => {
        await receiveInvite('Book club');

        render(renderInvites());

        expect(await screen.findByRole('listitem')).toHaveTextContent('You have not verified this person.');
    });

    test('says the person who invited has been verified once the user verified them', async () => {
        await receiveInvite('Book club');
        await gate.put('identity', `safety-number:${CREATOR}`, { verified: true, remoteKeyBase64: CREATOR });

        render(renderInvites());

        expect(await screen.findByRole('listitem')).toHaveTextContent('You have verified this person.');
    });

    test('does not count a verification made for a different key', async () => {
        await receiveInvite('Book club');
        await gate.put('identity', `safety-number:${CREATOR}`, { verified: true, remoteKeyBase64: OTHER });

        render(renderInvites());

        expect(await screen.findByRole('listitem')).toHaveTextContent('You have not verified this person.');
    });

    test('joining lists the group, reports it, and stops showing the invitation', async () => {
        const groupId = await receiveInvite('Book club');
        render(renderInvites());

        fireEvent.click(await screen.findByRole('button', { name: 'Join Book club' }));

        await waitFor(() => expect(onJoined).toHaveBeenCalledWith(groupId));
        await waitFor(() => expect(screen.queryByRole('listitem')).not.toBeInTheDocument());
        expect((await loadGroupIndex(gate)).groups.map((group) => group.name)).toEqual(['Book club']);
    });

    test('joining tells the person who invited', async () => {
        const groupId = await receiveInvite('Book club');
        render(renderInvites());

        fireEvent.click(await screen.findByRole('button', { name: 'Join Book club' }));

        await waitFor(() =>
            expect(transport.sent).toEqual([
                { recipientId: CREATOR, control: { type: 'join', groupId, inviteId: 'ab'.repeat(16) } },
            ]),
        );
    });

    test('declining stops showing the invitation and joins nothing', async () => {
        await receiveInvite('Book club');
        render(renderInvites());

        fireEvent.click(await screen.findByRole('button', { name: 'Decline Book club' }));

        await waitFor(() => expect(screen.queryByRole('listitem')).not.toBeInTheDocument());
        expect(onJoined).not.toHaveBeenCalled();
        expect((await loadGroupIndex(gate)).groups).toEqual([]);
        expect(transport.sent[0].control).toMatchObject({ type: 'decline' });
    });

    test('answers only the invitation whose button was pressed', async () => {
        await receiveInvite('Book club');
        await receiveInvite('Family', 'cd'.repeat(16));
        render(renderInvites());

        fireEvent.click(await screen.findByRole('button', { name: 'Decline Family' }));

        await waitFor(() => expect(screen.getAllByRole('listitem')).toHaveLength(1));
        expect((await loadInviteState(gate)).pending.map((invite) => invite.name)).toEqual(['Book club']);
    });

    test('says so when the person who invited could not be told', async () => {
        await receiveInvite('Book club');
        transport.sendEnvelope.mockRejectedValueOnce(new Error('relay refused'));
        render(renderInvites());

        fireEvent.click(await screen.findByRole('button', { name: 'Join Book club' }));

        expect(await screen.findByRole('status')).toHaveTextContent(
            'You joined Book club, but the person who invited you could not be told.',
        );
        expect(onJoined).toHaveBeenCalled();
    });

    test('keeps the invitation and says so when the group cannot be joined', async () => {
        const groupId = await receiveInvite('Book club');
        await addGroup(gate, 'Already here', groupId);
        render(renderInvites());

        fireEvent.click(await screen.findByRole('button', { name: 'Join Book club' }));

        expect(await screen.findByRole('alert')).toHaveTextContent(
            'Book club could not be joined. The invitation is still here.',
        );
        expect(screen.getByRole('button', { name: 'Join Book club' })).toBeInTheDocument();
        expect(onJoined).not.toHaveBeenCalled();
    });

    test('reads the stored invitations again when the refresh value changes', async () => {
        const { rerender } = render(renderInvites(0));
        await receiveInvite('Book club');

        rerender(renderInvites(1));

        expect(await screen.findByRole('button', { name: 'Join Book club' })).toBeInTheDocument();
    });

    test('says so when the invitations cannot be read', async () => {
        vi.spyOn(gate, 'get').mockRejectedValue(new Error('unreadable'));

        render(renderInvites());

        expect(await screen.findByRole('alert')).toHaveTextContent('Your invitations could not be read from this browser');
    });
});
