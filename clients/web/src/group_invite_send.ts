/**
 * The creator's side of inviting someone to a group.
 *
 * Adding a member changes the member list, so it gets the next revision and
 * the added person is sent an invitation that names the whole list. What is
 * stored is written before anything is sent: the new revision first, so a
 * revision number is never used for two different lists, and the record of the
 * invitation second, so the answer can be matched even if it arrives at once.
 * A send that then fails leaves a used revision and an unanswered invitation,
 * both harmless; inviting again replaces the invitation.
 */

import type { IdentityHandle } from '../../../core/bindings/wasm/pkg/index.js';
import { sendGroupControl, type GroupControlTransport } from './group_control_send';
import { loadInviteState, saveInviteState, withSentInvite } from './group_invites';
import { loadGroupOrigin, nextInvite, saveGroupOrigin } from './group_origin';
import { loadGroupIndex } from './group_store';
import type { StorageGate } from './storage';

export interface InviteToGroupArgs {
    gate: StorageGate;
    identity: InstanceType<typeof IdentityHandle>;
    /** This client's own recipient ID. */
    selfRecipientId: string;
    groupId: string;
    /** Every member's recipient ID after the change, this client and the invited person included. */
    members: string[];
    /** The person to invite. */
    recipientId: string;
    /** A connection whose envelopes are delivered as direct messages. */
    transport: GroupControlTransport;
}

/**
 * Invite `recipientId` to a group this client created.
 *
 * Resolves `'sent'` once the relay accepted the invitation, and
 * `'not-creator'`, having stored and sent nothing, for a group this client
 * holds no origin for or did not create: only a group's creator invites.
 * Rejects when the invitation could not be stored or sent.
 */
export async function inviteToGroup({
    gate,
    identity,
    selfRecipientId,
    groupId,
    members,
    recipientId,
    transport,
}: InviteToGroupArgs): Promise<'sent' | 'not-creator'> {
    const origin = await loadGroupOrigin(gate, groupId);
    if (origin === null || origin.creatorId !== selfRecipientId) return 'not-creator';
    const listed = (await loadGroupIndex(gate)).groups.find((group) => group.id === groupId);
    if (listed === undefined) throw new Error('unknown group');

    const next = nextInvite(origin, groupId, selfRecipientId, listed.name, members, recipientId);
    await saveGroupOrigin(gate, groupId, next.origin);
    await saveInviteState(
        gate,
        withSentInvite(await loadInviteState(gate), groupId, recipientId, next.control.inviteId),
    );
    await sendGroupControl(identity, recipientId, next.control, transport);
    return 'sent';
}
