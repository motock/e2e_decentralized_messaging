/** @vitest-environment jsdom */
//
// TDD tests for GRP-7: attributing received group messages to a sender, and
// surfacing group send failures in the UI.
//
// GAP A — a received group message is appended with no sender identity, so
// every group collapses into one flat, unattributed log. Attribution is
// derived from the wrapper roster that is ALREADY on the wire (no protocol
// change): `GroupSession::new` ignores the sender's own public key and starts
// with an empty member list, so the roster of a received envelope lists exactly
// the members the SENDER addressed — every member except the sender. The sender
// is therefore the one known group member whose public key is absent from the
// roster, and the local user's own key is always present (the sender addressed
// them), which doubles as the "was this envelope addressed to me?" check.
//
// GAP B — the fan-out is fire-and-forget (`void ... .catch(console.warn)`), so a
// relay failure is visible only in the console. These tests pin that the
// fan-out is awaited and its per-member outcome is surfaced honestly: a total
// failure is not rendered as sent, and a partial failure is reported as
// "sent to N of M" rather than as blanket success or blanket failure.
//
// The real WASM group crypto is used (group_create / group_add_member /
// group_encrypt / group_decrypt / generate_prekey_bundle); only the network
// transport boundary is mocked, matching the repo convention established in
// group_send_receive.test.tsx.

import '@testing-library/jest-dom';
import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, act, fireEvent, within } from '@testing-library/react';

// ── Mutable fixtures ───────────────────────────────────────────────────────
//
// vi.mock factories are hoisted and file-scoped, so per-test variation is done
// via module-level variables that the mock reads at call time.

/** Map of recipientId → prekey bundle bytes that lookupPrekey will return. */
let prekeyBundles: Record<string, Uint8Array>;
/** Map of recipientId → error message; sendEnvelope rejects for those members. */
let sendRejections: Record<string, string>;
/** Destructive store-and-forward mailboxes, keyed by recipient ID. */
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

// The receiving client's new group takes the ID the fixture messages are
// signed for (FIXTURE_GROUP_ID in signed_group_fixture.ts): the one core
// function that derives a group ID is replaced, the rest of the core is real.
vi.mock('../../../core/bindings/wasm/pkg/index.js', async (importOriginal) => ({
    ...(await importOriginal<typeof import('../../../core/bindings/wasm/pkg/index.js')>()),
    derive_group_id: () =>
        Uint8Array.from('00112233445566778899aabbccddeeff'.match(/../g)!, (byte) => parseInt(byte, 16)),
}));

vi.mock('../src/storage_key', () => ({
    getStorageKey: () => new Uint8Array(32),
}));

import { StorageGate as MockStorageGate } from '../src/storage';
import { GroupConversation } from '../src/GroupConversation';
import {
    generate_identity,
    group_create,
    group_add_member,
    group_encrypt,
    generate_prekey_bundle,
    bundle_identity_key_bytes,
    seal_for_identity,
} from '../../../core/bindings/wasm/pkg/index.js';
import { groupPayloadBytes, signedGroupFrame, signedGroupMessage } from './signed_group_fixture';

// ── Helpers ────────────────────────────────────────────────────────────────

/** Derive a base64 recipient ID from a public key, matching identity.ts. */
function recipientIdFromPublicBytes(publicBytes: Uint8Array): string {
    let binary = '';
    for (let i = 0; i < publicBytes.length; i++) {
        binary += String.fromCharCode(publicBytes[i]);
    }
    return btoa(binary);
}

/**
 * The short, stable sender label the UI is expected to render: the first four
 * bytes of the sender's public identity key, hex-encoded (8 characters).
 */
function shortLabel(publicBytes: Uint8Array): string {
    return Array.from(publicBytes.slice(0, 4))
        .map((b) => b.toString(16).padStart(2, '0'))
        .join('');
}

/** Flush pending microtasks + timer callbacks under fake timers. */
async function flush() {
    await act(async () => {
        await vi.advanceTimersByTimeAsync(0);
    });
}

/** Advance fake timers by ms and flush microtasks, wrapped in act. */
async function tick(ms: number) {
    await act(async () => {
        await vi.advanceTimersByTimeAsync(ms);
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
            const rejection = sendRejections[recipientId];
            if (rejection) throw new Error(rejection);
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

/** Render the group view, create the group and add each peer by recipient ID. */
async function renderGroupWithPeers(
    selfIdentity: ReturnType<typeof generate_identity>,
    selfRecipientId: string,
    peerIds: string[],
) {
    const transport = makeTransport();
    render(
        <GroupConversation
            transport={transport}
            identity={selfIdentity}
            selfRecipientId={selfRecipientId}
        />,
    );
    await flush();
    fireEvent.click(screen.getByTestId('create-group-button'));
    await flush();
    for (const peerId of peerIds) {
        fireEvent.change(screen.getByTestId('group-peer-id-input'), { target: { value: peerId } });
        fireEvent.click(screen.getByTestId('add-peer-button'));
        await flush();
    }
    return transport;
}

/** The message row (`.group-msg`) that contains the given plaintext. */
function rowFor(plaintext: string): HTMLElement {
    const el = screen.getByText(plaintext).closest('.group-msg');
    if (!el) throw new Error(`no message row found for ${plaintext}`);
    return el as HTMLElement;
}

beforeEach(() => {
    prekeyBundles = {};
    sendRejections = {};
    mailboxes = new Map();
    (MockStorageGate as unknown as { __store: Map<string, unknown> }).__store.clear();
    vi.useFakeTimers();
});

afterEach(() => {
    vi.useRealTimers();
});

// ── Tests ──────────────────────────────────────────────────────────────────

describe('GRP-7 group message attribution', () => {
    test('the identity key extracted from a prekey bundle is the same 33-byte key as public_bytes()', async () => {
        // The attribution rule compares wrapper-roster public keys against the
        // keys the component learned via lookupPrekey + bundle_identity_key_bytes,
        // so those two encodings must be byte-identical. This pins that
        // invariant rather than assuming it.
        const peer = generate_identity();
        const bundle = generate_prekey_bundle(peer);
        expect(Array.from(bundle_identity_key_bytes(bundle))).toEqual(
            Array.from(peer.public_bytes()),
        );
    });

    test('a received group message renders with its sender label, and two senders are distinguishable', async () => {
        const self = generate_identity();
        const selfPublic = self.public_bytes();
        const selfRecipientId = recipientIdFromPublicBytes(selfPublic);

        const p1 = generate_identity();
        const p1Public = p1.public_bytes();
        const p1Id = recipientIdFromPublicBytes(p1Public);

        const p2 = generate_identity();
        const p2Public = p2.public_bytes();
        const p2Id = recipientIdFromPublicBytes(p2Public);

        prekeyBundles[p1Id] = generate_prekey_bundle(p1);
        prekeyBundles[p2Id] = generate_prekey_bundle(p2);

        // Each sender's own group session contains the OTHER members (a sender
        // never adds itself), so the roster on the wire is [self, other peer].
        const p1Group = group_add_member(
            group_add_member(group_create(p1), selfPublic),
            p2Public,
        );
        const p2Group = group_add_member(
            group_add_member(group_create(p2), selfPublic),
            p1Public,
        );

        const transport = makeTransport();
        await transport.sendEnvelope(
            selfRecipientId,
            seal_for_identity(selfPublic, signedGroupMessage(p1, p1Group, 'hello from p1')),
        );
        await transport.sendEnvelope(
            selfRecipientId,
            seal_for_identity(selfPublic, signedGroupMessage(p2, p2Group, 'hello from p2')),
        );
        // A third message from p1 again — its label must match p1's first
        // message (a label derived from the message's index would not).
        await transport.sendEnvelope(
            selfRecipientId,
            seal_for_identity(selfPublic, signedGroupMessage(p1, p1Group, 'hello again from p1')),
        );

        render(
            <GroupConversation
                transport={transport}
                identity={self}
                selfRecipientId={selfRecipientId}
            />,
        );
        await flush();
        fireEvent.click(screen.getByTestId('create-group-button'));
        await flush();
        for (const peerId of [p1Id, p2Id]) {
            fireEvent.change(screen.getByTestId('group-peer-id-input'), { target: { value: peerId } });
            fireEvent.click(screen.getByTestId('add-peer-button'));
            await flush();
        }

        // One envelope per poll (the mailbox is destructive).
        await tick(5000);
        await tick(5000);
        await tick(5000);

        const label1 = shortLabel(p1Public);
        const label2 = shortLabel(p2Public);
        expect(label1).not.toEqual(label2);

        expect(screen.getByText('hello from p1')).toBeInTheDocument();
        expect(screen.getByText('hello from p2')).toBeInTheDocument();
        expect(screen.getByText('hello again from p1')).toBeInTheDocument();

        // Each message carries its own sender's label...
        expect(within(rowFor('hello from p1')).getByText(label1)).toBeInTheDocument();
        expect(within(rowFor('hello from p2')).getByText(label2)).toBeInTheDocument();
        // ...and the same sender always gets the same label.
        expect(within(rowFor('hello again from p1')).getByText(label1)).toBeInTheDocument();
        expect(within(rowFor('hello from p2')).queryByText(label1)).not.toBeInTheDocument();

        // Both messages were received into the same group, so they carry the
        // same stable group id (not a per-message index).
        const groupId1 = rowFor('hello from p1').getAttribute('data-group-id');
        expect(groupId1).toBeTruthy();
        expect(rowFor('hello from p2').getAttribute('data-group-id')).toBe(groupId1);
        expect(rowFor('hello again from p1').getAttribute('data-group-id')).toBe(groupId1);
    });
});

describe('GRP-7 group send failures', () => {
    test('a rejected fan-out surfaces an error and does not render the message as sent', async () => {
        const self = generate_identity();
        const selfPublic = self.public_bytes();
        const selfRecipientId = recipientIdFromPublicBytes(selfPublic);

        const m1 = generate_identity();
        const m1Id = recipientIdFromPublicBytes(m1.public_bytes());
        prekeyBundles[m1Id] = generate_prekey_bundle(m1);

        const transport = await renderGroupWithPeers(self, selfRecipientId, [m1Id]);

        // The relay rejects the only member's send.
        sendRejections[m1Id] = 'relay unavailable';

        fireEvent.change(screen.getByTestId('group-message-input'), {
            target: { value: 'doomed message' },
        });
        fireEvent.click(screen.getByTestId('group-send-button'));
        await flush();

        // The failure is surfaced in the UI (not just the console)...
        expect(screen.getByRole('alert')).toBeInTheDocument();
        // ...and the message is NOT claimed as sent.
        const row = rowFor('doomed message');
        expect(within(row).getByTestId(/^send-status-/)).toHaveTextContent('failed');
        expect(within(row).queryByText('sent')).not.toBeInTheDocument();

        // The send contract still holds: one sendEnvelope call per real member,
        // with the ciphertext as a Uint8Array.
        expect(transport.sendEnvelope).toHaveBeenCalledTimes(1);
        expect(transport.sendEnvelope.mock.calls[0][0]).toBe(m1Id);
        expect(transport.sendEnvelope.mock.calls[0][1]).toBeInstanceOf(Uint8Array);

        // A later successful send must not erase the earlier failure.
        delete sendRejections[m1Id];
        fireEvent.change(screen.getByTestId('group-message-input'), {
            target: { value: 'second message' },
        });
        fireEvent.click(screen.getByTestId('group-send-button'));
        await flush();

        expect(within(rowFor('second message')).getByTestId(/^send-status-/)).toHaveTextContent('sent');
        expect(within(rowFor('doomed message')).getByTestId(/^send-status-/)).toHaveTextContent('failed');
    });
});

describe('GRP-7 boundary cases', () => {
    test('an envelope from a non-member fails closed — no plaintext is rendered', async () => {
        const self = generate_identity();
        const selfPublic = self.public_bytes();
        const selfRecipientId = recipientIdFromPublicBytes(selfPublic);

        const m1 = generate_identity();
        const m1Id = recipientIdFromPublicBytes(m1.public_bytes());
        prekeyBundles[m1Id] = generate_prekey_bundle(m1);

        // An outsider who is NOT a member of self's group addresses their
        // envelope to a third party instead of self, so the wrapper roster
        // parses cleanly but does not contain self's own key.
        const outsider = generate_identity();
        const victim = generate_identity();
        const outsiderGroup = group_add_member(group_create(outsider), victim.public_bytes());
        const outsiderEnvelope = signedGroupMessage(outsider, outsiderGroup, 'secret outsider plaintext');

        const transport = await renderGroupWithPeers(self, selfRecipientId, [m1Id]);
        await transport.sendEnvelope(selfRecipientId, seal_for_identity(selfPublic, outsiderEnvelope));
        await tick(5000);

        // Fail closed: no plaintext, no message row appended at all, and a
        // visible warning that names the real reason (the envelope was not
        // addressed to this member) — i.e. it was rejected BEFORE decryption,
        // not merely because the AEAD happened to fail.
        expect(screen.queryByText('secret outsider plaintext')).not.toBeInTheDocument();
        expect(screen.queryByTestId(/^message-/)).not.toBeInTheDocument();
        expect(screen.getByRole('alert')).toHaveTextContent(/not addressed to this member/i);
    });

    test('a partial fan-out is reported honestly, not as blanket success or failure', async () => {
        const self = generate_identity();
        const selfPublic = self.public_bytes();
        const selfRecipientId = recipientIdFromPublicBytes(selfPublic);

        const m1 = generate_identity();
        const m1Id = recipientIdFromPublicBytes(m1.public_bytes());
        const m2 = generate_identity();
        const m2Id = recipientIdFromPublicBytes(m2.public_bytes());
        const m3 = generate_identity();
        const m3Id = recipientIdFromPublicBytes(m3.public_bytes());
        prekeyBundles[m1Id] = generate_prekey_bundle(m1);
        prekeyBundles[m2Id] = generate_prekey_bundle(m2);
        prekeyBundles[m3Id] = generate_prekey_bundle(m3);

        const transport = await renderGroupWithPeers(self, selfRecipientId, [m1Id, m2Id, m3Id]);

        // Only M2's relay leg fails.
        sendRejections[m2Id] = 'relay unavailable';

        fireEvent.change(screen.getByTestId('group-message-input'), {
            target: { value: 'partial message' },
        });
        fireEvent.click(screen.getByTestId('group-send-button'));
        await flush();

        // One call per real member, each with the ciphertext as a Uint8Array.
        expect(transport.sendEnvelope).toHaveBeenCalledTimes(3);
        for (const call of transport.sendEnvelope.mock.calls) {
            expect(call[1]).toBeInstanceOf(Uint8Array);
        }

        const partialRow = rowFor('partial message');
        const partialStatus = within(partialRow).getByTestId(/^send-status-/);
        expect(partialStatus).toHaveTextContent('sent to 2 of 3');
        expect(partialStatus).not.toHaveTextContent('failed');
        expect(partialStatus.textContent).not.toBe('sent');

        // A later fully-successful send is reported as sent, and the earlier
        // partial result is still shown as partial.
        delete sendRejections[m2Id];
        fireEvent.change(screen.getByTestId('group-message-input'), {
            target: { value: 'full message' },
        });
        fireEvent.click(screen.getByTestId('group-send-button'));
        await flush();

        expect(within(rowFor('full message')).getByTestId(/^send-status-/)).toHaveTextContent('sent');
        expect(within(rowFor('partial message')).getByTestId(/^send-status-/)).toHaveTextContent(
            'sent to 2 of 3',
        );
    });
});

describe('signed group messages', () => {
    /**
     * Self with two members, m1 and m2, in the open group. Each member's own
     * group session addresses self and the other member, as its client would.
     */
    async function groupOfThree() {
        const self = generate_identity();
        const selfPublic = self.public_bytes();
        const selfRecipientId = recipientIdFromPublicBytes(selfPublic);
        const m1 = generate_identity();
        const m2 = generate_identity();
        const m1Id = recipientIdFromPublicBytes(m1.public_bytes());
        const m2Id = recipientIdFromPublicBytes(m2.public_bytes());
        prekeyBundles[m1Id] = generate_prekey_bundle(m1);
        prekeyBundles[m2Id] = generate_prekey_bundle(m2);
        const m1Group = group_add_member(group_add_member(group_create(m1), selfPublic), m2.public_bytes());
        const transport = await renderGroupWithPeers(self, selfRecipientId, [m1Id, m2Id]);
        /** Put `inner` in self's mailbox, sealed to self, and let one poll run. */
        const deliver = async (inner: Uint8Array) => {
            await transport.sendEnvelope(selfRecipientId, seal_for_identity(selfPublic, inner));
            await tick(5000);
        };
        return { selfPublic, m1, m2, m1Group, deliver };
    }

    test('should_show_a_signed_message_from_a_member', async () => {
        const { m1, m1Group, deliver } = await groupOfThree();

        await deliver(signedGroupMessage(m1, m1Group, 'signed by m1'));

        expect(within(rowFor('signed by m1')).getByText(shortLabel(m1.public_bytes()))).toBeInTheDocument();
    });

    test('should_discard_a_signed_message_from_someone_who_is_not_a_member', async () => {
        const { selfPublic, deliver } = await groupOfThree();
        const outsider = generate_identity();
        const outsiderGroup = group_add_member(group_create(outsider), selfPublic);

        await deliver(signedGroupMessage(outsider, outsiderGroup, 'outsider text'));

        expect(screen.queryByText('outsider text')).not.toBeInTheDocument();
        expect(screen.getByRole('alert')).toHaveTextContent(/not from a member of this group/i);
    });

    test('should_discard_group_mail_from_a_member_that_is_not_signed', async () => {
        const { m1, m1Group, deliver } = await groupOfThree();

        await deliver(group_encrypt(m1Group, m1, groupPayloadBytes(m1, 'unsigned text')));

        expect(screen.queryByText('unsigned text')).not.toBeInTheDocument();
        expect(screen.getByRole('alert')).toHaveTextContent(/could not be verified/i);
    });

    test('should_discard_a_message_whose_signature_was_changed', async () => {
        const { m1, m1Group, deliver } = await groupOfThree();
        const frame = signedGroupMessage(m1, m1Group, 'bad signature text');
        // Byte 51 is the first byte of the signature (see group_wire.ts).
        frame[51] ^= 0x01;

        await deliver(frame);

        expect(screen.queryByText('bad signature text')).not.toBeInTheDocument();
        expect(screen.getByRole('alert')).toHaveTextContent(/could not be verified/i);
    });

    test('should_discard_a_message_signed_for_another_group_than_its_text_names', async () => {
        const { m1, m1Group, deliver } = await groupOfThree();
        const ciphertext = group_encrypt(m1Group, m1, groupPayloadBytes(m1, 'moved text'));

        await deliver(signedGroupFrame(m1, ciphertext, 'ffeeddccbbaa99887766554433221100'));

        expect(screen.queryByText('moved text')).not.toBeInTheDocument();
        expect(screen.getByRole('alert')).toHaveTextContent(/a group this device has not joined/i);
    });

    test('should_discard_one_member_text_signed_by_another_member', async () => {
        const { m1, m2, m1Group, deliver } = await groupOfThree();
        // m1 wrote and encrypted the text; m2 passes it on under its own signature.
        const ciphertext = group_encrypt(m1Group, m1, groupPayloadBytes(m1, 'written by m1'));

        await deliver(signedGroupFrame(m2, ciphertext));

        expect(screen.queryByText('written by m1')).not.toBeInTheDocument();
        expect(screen.getByRole('alert')).toHaveTextContent(/could not be verified/i);
    });

    test('should_discard_signed_group_mail_whose_text_has_no_payload_header', async () => {
        const { m1, m1Group, deliver } = await groupOfThree();
        const ciphertext = group_encrypt(m1Group, m1, new TextEncoder().encode('bare text'));

        await deliver(signedGroupFrame(m1, ciphertext));

        expect(screen.queryByText('bare text')).not.toBeInTheDocument();
        expect(screen.getByRole('alert')).toHaveTextContent(/could not be verified/i);
    });

    test('should_show_a_message_once_when_it_is_delivered_twice', async () => {
        const { m1, m1Group, deliver } = await groupOfThree();
        const frame = signedGroupMessage(m1, m1Group, 'delivered twice');

        // Sealing is randomized, so the two envelopes differ byte for byte.
        await deliver(frame);
        await deliver(frame);

        expect(screen.getAllByText('delivered twice')).toHaveLength(1);
    });

    test('should_show_a_message_once_when_its_payload_is_encrypted_and_signed_again', async () => {
        const { m1, m1Group, deliver } = await groupOfThree();
        const payload = groupPayloadBytes(m1, 'encrypted twice');

        // The same message ID under two different ciphertexts.
        await deliver(signedGroupFrame(m1, group_encrypt(m1Group, m1, payload)));
        await deliver(signedGroupFrame(m1, group_encrypt(m1Group, m1, payload)));

        expect(screen.getAllByText('encrypted twice')).toHaveLength(1);
    });

    test('should_show_both_messages_when_two_members_use_the_same_message_id', async () => {
        const { selfPublic, m1, m2, m1Group, deliver } = await groupOfThree();
        const m2Group = group_add_member(group_add_member(group_create(m2), selfPublic), m1.public_bytes());
        const messageId = '0f1e2d3c4b5a69788796a5b4c3d2e1f0';

        await deliver(signedGroupFrame(m1, group_encrypt(m1Group, m1, groupPayloadBytes(m1, 'from m1', { messageId }))));
        await deliver(signedGroupFrame(m2, group_encrypt(m2Group, m2, groupPayloadBytes(m2, 'from m2', { messageId }))));

        expect(screen.getByText('from m1')).toBeInTheDocument();
        expect(screen.getByText('from m2')).toBeInTheDocument();
    });

    test('should_show_two_messages_with_the_same_text_from_one_member', async () => {
        const { m1, m1Group, deliver } = await groupOfThree();

        await deliver(signedGroupMessage(m1, m1Group, 'same words'));
        await deliver(signedGroupMessage(m1, m1Group, 'same words'));

        expect(screen.getAllByText('same words')).toHaveLength(2);
    });

    test('should_say_a_member_message_written_for_a_group_not_joined_was_not_read', async () => {
        const { m1, m1Group, deliver } = await groupOfThree();
        const otherGroupId = 'ffeeddccbbaa99887766554433221100';
        const ciphertext = group_encrypt(
            m1Group,
            m1,
            groupPayloadBytes(m1, 'for another group', { groupId: otherGroupId }),
        );

        await deliver(signedGroupFrame(m1, ciphertext, otherGroupId));

        expect(screen.queryByText('for another group')).not.toBeInTheDocument();
        expect(screen.getByRole('alert')).toHaveTextContent(/a group this device has not joined/i);
    });

    test('should_show_a_message_for_this_group_after_one_for_another_group_was_discarded', async () => {
        const { m1, m1Group, deliver } = await groupOfThree();
        const otherGroupId = 'ffeeddccbbaa99887766554433221100';
        const ciphertext = group_encrypt(
            m1Group,
            m1,
            groupPayloadBytes(m1, 'for another group', { groupId: otherGroupId }),
        );
        await deliver(signedGroupFrame(m1, ciphertext, otherGroupId));

        await deliver(signedGroupMessage(m1, m1Group, 'for this group'));

        expect(screen.getByText('for this group')).toBeInTheDocument();
    });
});
