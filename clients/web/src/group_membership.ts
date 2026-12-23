/**
 * The creator's member list, as the other members learn it.
 *
 * Only a group's creator changes who is in it. Each change has a revision,
 * and the creator sends the whole list at that revision to the people already
 * in the group, so someone invited earlier learns who was added later.
 *
 * A received list is believed only from the creator: the device the 1:1
 * session authenticated must be the one whose key derives the group ID. It
 * must be newer than the last one accepted, so a replayed older list cannot
 * bring back a person who was removed. An accepted list is stored here and
 * nothing else is touched: the group's keys are changed by the group view
 * when it reads this record.
 */

import type { IdentityHandle } from '../../../core/bindings/wasm/pkg/index.js';
import { bytesToBase64 } from './base64';
import { MAX_INVITED_MEMBERS, type GroupControl } from './group_control';
import { sendGroupControl, type GroupControlTransport } from './group_control_send';
import { updateInviteState } from './group_invites';
import { loadGroupOrigin, saveGroupOrigin } from './group_origin';
import { isGroupId } from './group_store';
import { MAX_GROUP_REVISION, isGroupRevision } from './group_wire';
import { recipientIdToPublicBytes } from './identity';
import type { StorageGate } from './storage';

const MEMBERS_STORE = 'session' as const;

/** The creator's member list this client last accepted for a group. */
export interface PublishedMembers {
    version: 1;
    revision: number;
    /** Recipient IDs of everyone in the group at this revision, the creator included. */
    members: string[];
}

export function groupMembersRecordId(groupId: string): string {
    if (!isGroupId(groupId)) throw new Error('unknown group');
    return `group-members:${groupId}`;
}

/** The stored list if `raw` is one. Otherwise null: a damaged record is no list. */
export function validatedPublishedMembers(raw: unknown): PublishedMembers | null {
    if (typeof raw !== 'object' || raw === null) return null;
    const { version, revision, members } = raw as Record<string, unknown>;
    if (version !== 1 || !isGroupRevision(revision)) return null;
    if (!Array.isArray(members) || members.length === 0 || members.length > MAX_INVITED_MEMBERS) return null;
    if (!members.every((member) => typeof member === 'string' && recipientIdToPublicBytes(member) !== null)) return null;
    if (new Set(members).size !== members.length) return null;
    return { version: 1, revision, members: [...(members as string[])] };
}

export async function loadPublishedMembers(gate: StorageGate, groupId: string): Promise<PublishedMembers | null> {
    return validatedPublishedMembers(await gate.get(MEMBERS_STORE, groupMembersRecordId(groupId)));
}

/**
 * The revision of the creator's list that removed this client from a group,
 * or null when it was not removed: no list is held, or the list names it.
 */
export async function removedAtRevision(
    gate: StorageGate,
    groupId: string,
    selfRecipientId: string,
): Promise<number | null> {
    const published = await loadPublishedMembers(gate, groupId);
    return published !== null && !published.members.includes(selfRecipientId) ? published.revision : null;
}

/** Store `list` as the creator's member list this client holds for a group. */
export async function storePublishedMembers(gate: StorageGate, groupId: string, list: PublishedMembers): Promise<void> {
    await gate.put(MEMBERS_STORE, groupMembersRecordId(groupId), list);
}

export interface AcceptMembersArgs {
    gate: StorageGate;
    /** This client's own recipient ID. */
    selfRecipientId: string;
    control: Extract<GroupControl, { type: 'members' }>;
    /** The identity key the 1:1 session authenticated for the message. */
    senderKey: Uint8Array;
}

/**
 * Record a member list received from a group's creator. Resolves true when
 * it changed what is stored, false when it was ignored.
 *
 * For a group this client is in, the list is stored for the group view and
 * the group's revision moves forward. For a group this client was invited to
 * and has not answered, the waiting invitation takes the new list, or is
 * dropped when the list no longer names this client. Anything else is
 * ignored: a list from someone other than the creator, one that does not name
 * the creator, and one that is not newer than what is held.
 */
export async function acceptMembers({ gate, selfRecipientId, control, senderKey }: AcceptMembersArgs): Promise<boolean> {
    const senderId = bytesToBase64(senderKey);
    if (senderId === selfRecipientId || !control.members.includes(senderId)) return false;

    // loadGroupOrigin gives an origin only when its creator's key derives the
    // group ID, so matching the sender against it proves the sender created
    // this group.
    const origin = await loadGroupOrigin(gate, control.groupId);
    if (origin !== null) {
        if (origin.creatorId !== senderId || control.revision <= origin.revision) return false;
        const list: PublishedMembers = { version: 1, revision: control.revision, members: [...control.members] };
        // The list first: a revision that moved without its list would make
        // this client refuse the same list when it is sent again.
        await gate.put(MEMBERS_STORE, groupMembersRecordId(control.groupId), list);
        await saveGroupOrigin(gate, control.groupId, { ...origin, revision: control.revision });
        if (!control.members.includes(selfRecipientId)) {
            // Removed: an invitation to come back that this list overtook is void.
            await updateInviteState(gate, (state) => {
                const pending = state.pending.filter(
                    (invite) => !(invite.groupId === control.groupId && invite.revision < control.revision),
                );
                return pending.length === state.pending.length ? state : { ...state, pending };
            });
        }
        return true;
    }

    let isChanged = false;
    await updateInviteState(gate, (state) => {
        const waiting = state.pending.find(
            (invite) => invite.groupId === control.groupId && invite.creatorId === senderId,
        );
        if (waiting === undefined || control.revision <= waiting.revision) return state;
        isChanged = true;
        if (!control.members.includes(selfRecipientId)) {
            return { ...state, pending: state.pending.filter((invite) => invite !== waiting) };
        }
        const updated = { ...waiting, revision: control.revision, members: [...control.members] };
        return { ...state, pending: state.pending.map((invite) => (invite === waiting ? updated : invite)) };
    });
    return isChanged;
}

export interface PublishMembersArgs {
    gate: StorageGate;
    identity: InstanceType<typeof IdentityHandle>;
    /** This client's own recipient ID. */
    selfRecipientId: string;
    groupId: string;
    /** Every member's recipient ID after the change, this client included. */
    members: string[];
    /** Who to tell. This client is never told. */
    recipients: string[];
    /**
     * True when the list changed without an invitation, which is what gives a
     * change its revision otherwise: a person was removed.
     */
    isNewRevision: boolean;
    /** A connection whose envelopes are delivered as direct messages. */
    transport: GroupControlTransport;
}

/**
 * Send the member list of a group this client created to `recipients`.
 *
 * Resolves with the recipients who could not be told (none when all were),
 * and with `'not-creator'`, having stored and sent nothing, for a group this
 * client holds no origin for or did not create. A new revision is stored
 * before anything is sent, so a revision is never used for two lists. Rejects
 * when the list is not one that can be sent or the revision cannot be stored.
 */
export async function publishMembers({
    gate,
    identity,
    selfRecipientId,
    groupId,
    members,
    recipients,
    isNewRevision,
    transport,
}: PublishMembersArgs): Promise<string[] | 'not-creator'> {
    const origin = await loadGroupOrigin(gate, groupId);
    if (origin === null || origin.creatorId !== selfRecipientId) return 'not-creator';
    if (!members.includes(selfRecipientId)) throw new Error('the member list must name the creator');

    let revision = origin.revision;
    if (isNewRevision) {
        if (revision >= MAX_GROUP_REVISION) throw new Error('the group has changed too many times');
        revision += 1;
        await saveGroupOrigin(gate, groupId, { ...origin, revision });
    }
    if (!isGroupRevision(revision)) throw new Error('the group has no member list to send yet');

    const control: GroupControl = { type: 'members', groupId, revision, members: [...members] };
    const notTold: string[] = [];
    for (const recipientId of new Set(recipients)) {
        if (recipientId === selfRecipientId) continue;
        try {
            await sendGroupControl(identity, recipientId, control, transport);
        } catch {
            notTold.push(recipientId);
        }
    }
    return notTold;
}
