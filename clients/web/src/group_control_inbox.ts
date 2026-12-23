/**
 * What this client does with a group control message it received.
 *
 * Control messages arrive in 1:1 mail. An invitation that can be believed is
 * kept until the user joins or declines (for a group this client already
 * holds, only when this client left it or was removed, and is invited again); an answer is recorded against the
 * invitation this client sent, and so is that person leaving later; the creator's new member list is stored for
 * the group it belongs to. Everything else is ignored here. Who sent the
 * message is the key the 1:1 session authenticated, never a field of it.
 */

import { bytesToBase64 } from './base64';
import type { GroupControl } from './group_control';
import { inviteFromControl, updateInviteState, withAnswer, withLeave, withReceivedInvite } from './group_invites';
import { departedAtRevision } from './group_leave';
import { acceptMembers } from './group_membership';
import { loadGroupIndex } from './group_store';
import type { StorageGate } from './storage';

export interface ReceiveGroupControlArgs {
    gate: StorageGate;
    /** This client's own recipient ID. */
    selfRecipientId: string;
    control: GroupControl;
    /** The identity key the 1:1 session authenticated for the message. */
    senderKey: Uint8Array;
    /** Milliseconds since the epoch. */
    now: number;
}

/**
 * Record a received control message. Resolves true when it changed what is
 * stored, and false when it was ignored: an invitation that cannot be
 * believed, one already held or answered, an answer or a leave nobody was waiting for,
 * a member list that is not the creator's or not newer than the one held.
 * Rejects when the change could not be stored.
 */
export async function receiveGroupControl({
    gate,
    selfRecipientId,
    control,
    senderKey,
    now,
}: ReceiveGroupControlArgs): Promise<boolean> {
    let isChanged = false;
    if (control.type === 'invite') {
        const invite = inviteFromControl(control, senderKey, selfRecipientId, now);
        if (invite === null) return false;
        let heldGroupIds = (await loadGroupIndex(gate)).groups.map((group) => group.id);
        if (heldGroupIds.includes(invite.groupId)) {
            // A group this client left or was removed from can be joined
            // again, but only by an invitation newer than its departure.
            const departedAt = await departedAtRevision(gate, invite.groupId, selfRecipientId);
            if (departedAt === null || invite.revision <= departedAt) return false;
            heldGroupIds = heldGroupIds.filter((groupId) => groupId !== invite.groupId);
        }
        await updateInviteState(gate, (state) => {
            const next = withReceivedInvite(state, invite, heldGroupIds);
            isChanged = next !== state;
            return next;
        });
        return isChanged;
    }
    if (control.type === 'members') return acceptMembers({ gate, selfRecipientId, control, senderKey });
    const senderRecipientId = bytesToBase64(senderKey);
    await updateInviteState(gate, (state) => {
        // A leave is only recorded here. The group view of the creator takes
        // the person out of the group, which is what tells everyone else.
        const next =
            control.type === 'leave'
                ? withLeave(state, control, senderRecipientId)
                : withAnswer(state, control, senderRecipientId);
        isChanged = next !== state;
        return next;
    });
    return isChanged;
}
