/**
 * Where a group came from: its creator, the salt its ID was derived with, and
 * the revision of its member list.
 *
 * A group's ID is derived from its creator's identity key and a random salt
 * (see `creatorGroupId`), so anyone holding the creator's recipient ID and the
 * salt can check the ID. This record keeps those two values beside the group:
 * the creator needs them to write invitations, and a member needs them to
 * know whose invitations and membership changes to believe.
 *
 * A stored record is believed only if it still derives the ID of the group it
 * is stored under. One that does not is treated as missing, never repaired.
 */

import { creatorGroupId } from './group_invites';
import { MAX_INVITED_MEMBERS, type GroupControl } from './group_control';
import { isGroupId, newGroupId } from './group_store';
import { MAX_GROUP_REVISION, isGroupRevision } from './group_wire';
import { recipientIdToPublicBytes } from './identity';
import type { StorageGate } from './storage';

const ORIGIN_STORE = 'session' as const;

export interface GroupOrigin {
    version: 1;
    /** The recipient ID of the device that created the group. */
    creatorId: string;
    /** 32 lowercase hex characters; with the creator's key it derives the group ID. */
    salt: string;
    /** The revision of the member list this client last wrote or accepted. */
    revision: number;
}

/** The record a group's origin is stored in. */
export function groupOriginRecordId(groupId: string): string {
    if (!isGroupId(groupId)) throw new Error('unknown group');
    return `group-origin:${groupId}`;
}

/** True when `origin`'s creator and salt derive `groupId`. */
function derives(origin: { creatorId: string; salt: string }, groupId: string): boolean {
    const creatorKey = recipientIdToPublicBytes(origin.creatorId);
    return creatorKey !== null && creatorGroupId(creatorKey, origin.salt) === groupId;
}

/**
 * A new group created by the device whose recipient ID is `creatorId`: a
 * fresh salt, the ID it derives, and the origin to store. The member list
 * starts at revision 0; the first invitation carries revision 1.
 */
export function newGroupOrigin(creatorId: string): { groupId: string; origin: GroupOrigin } {
    const creatorKey = recipientIdToPublicBytes(creatorId);
    if (creatorKey === null) throw new Error('not a recipient ID');
    const salt = newGroupId();
    const groupId = creatorGroupId(creatorKey, salt);
    if (groupId === null) throw new Error('the group ID could not be derived');
    return { groupId, origin: { version: 1, creatorId, salt, revision: 0 } };
}

/** Read a stored origin for `groupId`; null when it is missing or does not derive that ID. */
export function validatedGroupOrigin(raw: unknown, groupId: string): GroupOrigin | null {
    if (typeof raw !== 'object' || raw === null) return null;
    const { version, creatorId, salt, revision } = raw as Record<string, unknown>;
    if (version !== 1 || typeof creatorId !== 'string' || !isGroupId(salt)) return null;
    if (revision !== 0 && !isGroupRevision(revision)) return null;
    if (!derives({ creatorId, salt }, groupId)) return null;
    return { version: 1, creatorId, salt, revision };
}

export async function loadGroupOrigin(gate: StorageGate, groupId: string): Promise<GroupOrigin | null> {
    return validatedGroupOrigin(await gate.get(ORIGIN_STORE, groupOriginRecordId(groupId)), groupId);
}

/** Store `origin` for `groupId`. Refuses an origin that does not derive that ID. */
export async function saveGroupOrigin(gate: StorageGate, groupId: string, origin: GroupOrigin): Promise<void> {
    if (!derives(origin, groupId)) throw new Error('the origin does not belong to this group');
    await gate.put(ORIGIN_STORE, groupOriginRecordId(groupId), origin);
}

/**
 * The invitation the creator sends `recipientId` for a member list that has
 * just changed, and the origin to store once it is sent. `members` is every
 * member's recipient ID at the new revision, the creator and the invited
 * person included. Only the creator writes invitations.
 */
export function nextInvite(
    origin: GroupOrigin,
    groupId: string,
    selfRecipientId: string,
    name: string,
    members: string[],
    recipientId: string,
): { control: Extract<GroupControl, { type: 'invite' }>; origin: GroupOrigin } {
    if (origin.creatorId !== selfRecipientId) throw new Error('only the creator of a group can invite to it');
    if (!derives(origin, groupId)) throw new Error('the origin does not belong to this group');
    if (recipientId === selfRecipientId) throw new Error('the creator is already in the group');
    if (!members.includes(selfRecipientId) || !members.includes(recipientId)) {
        throw new Error('the member list must name the creator and the invited person');
    }
    if (members.length > MAX_INVITED_MEMBERS) throw new Error('too many members');
    if (origin.revision >= MAX_GROUP_REVISION) throw new Error('the group has changed too many times');
    const revision = origin.revision + 1;
    return {
        control: { type: 'invite', groupId, salt: origin.salt, inviteId: newGroupId(), revision, name, members: [...members] },
        origin: { ...origin, revision },
    };
}
