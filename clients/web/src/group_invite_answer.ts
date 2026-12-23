/**
 * The invited person's side of an invitation: joining or declining.
 *
 * Joining stores everything the group view needs to open the group (where it
 * came from, who is in it, its place in the list) before the invitation is
 * marked answered, and only then tells the creator. Declining stores nothing
 * about the group. An answer that could not be sent leaves the local result in
 * place and is reported, not undone: the creator simply still sees "invited".
 *
 * Only an invitation this client is still holding is answered, and it is
 * checked again against the creator's key on the way, so a stored invitation
 * that no longer derives its group ID is refused.
 */

import type { IdentityHandle } from '../../../core/bindings/wasm/pkg/index.js';
import { sendGroupControl, type GroupControlTransport } from './group_control_send';
import { recipientIdToPublicBytes } from './identity';
import { loadInviteState, updateInviteState, withAnsweredInvite, type PendingInvite } from './group_invites';
import { saveGroupOrigin } from './group_origin';
import { clearLeftGroup, departedAtRevision } from './group_leave';
import { storePublishedMembers } from './group_membership';
import { addGroup, groupStateRecordId, loadGroupIndex, setActiveGroup } from './group_store';
import type { StorageGate } from './storage';

export interface AnswerInviteArgs {
    gate: StorageGate;
    identity: InstanceType<typeof IdentityHandle>;
    /** This client's own recipient ID. */
    selfRecipientId: string;
    /** The invitation being answered: its group ID and invite ID. */
    groupId: string;
    inviteId: string;
    /** A connection whose envelopes are delivered as direct messages. */
    transport: GroupControlTransport;
}

/** `'told'` when the creator was sent the answer, `'not-told'` when sending it failed. */
export type AnswerOutcome = 'told' | 'not-told';

async function heldInvite(gate: StorageGate, groupId: string, inviteId: string): Promise<PendingInvite> {
    const invite = (await loadInviteState(gate)).pending.find(
        (pending) => pending.groupId === groupId && pending.inviteId === inviteId,
    );
    if (invite === undefined) throw new Error('unknown invitation');
    return invite;
}

async function tellCreator(
    { identity, transport }: AnswerInviteArgs,
    invite: PendingInvite,
    type: 'join' | 'decline',
): Promise<AnswerOutcome> {
    try {
        await sendGroupControl(
            identity,
            invite.creatorId,
            { type, groupId: invite.groupId, inviteId: invite.inviteId },
            transport,
        );
        return 'told';
    } catch {
        return 'not-told';
    }
}

/**
 * Join the group an invitation this client holds is for. Once this resolves
 * the group is in the list, open, with the invitation's members. Rejects,
 * leaving the invitation waiting, when it is not held, cannot be believed, or
 * the group could not be stored.
 */
export async function joinInvitedGroup(args: AnswerInviteArgs): Promise<AnswerOutcome> {
    const { gate, selfRecipientId, groupId, inviteId } = args;
    const invite = await heldInvite(gate, groupId, inviteId);
    const members = invite.members
        .filter((recipientId) => recipientId !== selfRecipientId)
        .map((recipientId) => {
            const publicBytes = recipientIdToPublicBytes(recipientId);
            if (publicBytes === null) throw new Error('the invitation names a member that is not a recipient ID');
            return { recipientId, publicBytes: Array.from(publicBytes) };
        });

    if ((await loadGroupIndex(gate)).groups.some((group) => group.id === groupId)) {
        // Nothing is written over a group this client already holds, unless
        // it left or was removed and its creator then invited it again. Then the
        // group it has is kept, and the invitation's list becomes the
        // creator's list it holds: the group view adds and removes members to
        // match, and no longer counts this client as removed.
        const departedAt = await departedAtRevision(gate, groupId, selfRecipientId);
        if (departedAt === null || invite.revision <= departedAt) throw new Error('group already exists');
        // The list before the revision, as when a list is accepted.
        await storePublishedMembers(gate, groupId, {
            version: 1,
            revision: invite.revision,
            members: [...invite.members],
        });
        await saveGroupOrigin(gate, groupId, {
            version: 1,
            creatorId: invite.creatorId,
            salt: invite.salt,
            revision: invite.revision,
        });
        await clearLeftGroup(gate, groupId);
        await setActiveGroup(gate, groupId);
        await updateInviteState(gate, (state) => withAnsweredInvite(state, groupId, inviteId));
        return tellCreator(args, invite, 'join');
    }
    // saveGroupOrigin refuses an origin that does not derive the group ID.
    await saveGroupOrigin(gate, groupId, {
        version: 1,
        creatorId: invite.creatorId,
        salt: invite.salt,
        revision: invite.revision,
    });
    await gate.put('session', groupStateRecordId(groupId), { members });
    await addGroup(gate, invite.name, groupId);
    await updateInviteState(gate, (state) => withAnsweredInvite(state, groupId, inviteId));
    return tellCreator(args, invite, 'join');
}

/**
 * Decline an invitation this client holds. Nothing about the group is stored.
 * Rejects, leaving the invitation waiting, when it is not held or the answer
 * could not be recorded.
 */
export async function declineInvite(args: AnswerInviteArgs): Promise<AnswerOutcome> {
    const { gate, groupId, inviteId } = args;
    const invite = await heldInvite(gate, groupId, inviteId);
    await updateInviteState(gate, (state) => withAnsweredInvite(state, groupId, inviteId));
    return tellCreator(args, invite, 'decline');
}
