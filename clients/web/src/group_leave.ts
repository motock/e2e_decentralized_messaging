/**
 * Leaving a group someone else created.
 *
 * Only a group's creator changes its member list, so leaving is two things:
 * this client records that it left, which takes effect here at once, and it
 * tells the creator, whose client removes it for everyone else. Until the
 * creator's client has done that the others still send to this client; what
 * they send is not read.
 *
 * A group that was left stays on this device with what it had received. It
 * can be joined again only by an invitation newer than the group was when
 * this client left it.
 */

import type { IdentityHandle } from '../../../core/bindings/wasm/pkg/index.js';
import { sendGroupControl, type GroupControlTransport } from './group_control_send';
import { loadInviteState, type InviteState } from './group_invites';
import { removedAtRevision } from './group_membership';
import { loadGroupOrigin } from './group_origin';
import { isGroupId } from './group_store';
import { isGroupRevision } from './group_wire';
import type { StorageGate } from './storage';

const LEFT_STORE = 'session' as const;

/** That this client left a group, and what the group's revision was then. */
export interface LeftGroup {
    version: 1;
    revision: number;
    /** False until the creator was sent the news. */
    isCreatorTold: boolean;
}

export function groupLeftRecordId(groupId: string): string {
    if (!isGroupId(groupId)) throw new Error('unknown group');
    return `group-left:${groupId}`;
}

/** The stored record if `raw` is one. Otherwise null: a damaged record is no record. */
export function validatedLeftGroup(raw: unknown): LeftGroup | null {
    if (typeof raw !== 'object' || raw === null) return null;
    const { version, revision, isCreatorTold } = raw as Record<string, unknown>;
    if (version !== 1 || !isGroupRevision(revision) || typeof isCreatorTold !== 'boolean') return null;
    return { version: 1, revision, isCreatorTold };
}

/** What is recorded about this client leaving a group, or null when it did not. */
export async function loadLeftGroup(gate: StorageGate, groupId: string): Promise<LeftGroup | null> {
    return validatedLeftGroup(await gate.get(LEFT_STORE, groupLeftRecordId(groupId)));
}

/** Forget that this client left a group: it joined again. */
export async function clearLeftGroup(gate: StorageGate, groupId: string): Promise<void> {
    await gate.put(LEFT_STORE, groupLeftRecordId(groupId), null);
}

/**
 * The revision at which this client stopped being in a group it holds,
 * because the creator removed it or because it left. Null when it is still in
 * the group. A removal is never older than a leave held with it: the creator's
 * list is accepted only when it is newer than the group was.
 */
export async function departedAtRevision(
    gate: StorageGate,
    groupId: string,
    selfRecipientId: string,
): Promise<number | null> {
    const removedAt = await removedAtRevision(gate, groupId, selfRecipientId);
    if (removedAt !== null) return removedAt;
    return (await loadLeftGroup(gate, groupId))?.revision ?? null;
}

/** The ID of the invitation this client last answered for a group, or null. */
function lastAnsweredInviteId(state: InviteState, groupId: string): string | null {
    const prefix = `${groupId}:`;
    const key = [...state.answered].reverse().find((entry) => entry.startsWith(prefix));
    return key === undefined ? null : key.slice(prefix.length);
}

export interface LeaveGroupArgs {
    gate: StorageGate;
    identity: InstanceType<typeof IdentityHandle>;
    /** This client's own recipient ID. */
    selfRecipientId: string;
    groupId: string;
    /** A connection whose envelopes are delivered as direct messages. */
    transport: GroupControlTransport;
}

/** `'told'` when the creator was sent the news, `'not-told'` when sending it failed. */
export type LeaveOutcome = 'told' | 'not-told';

/**
 * Leave a group. That this client left is stored before the creator is told,
 * so a creator that cannot be reached does not keep this client in the group:
 * the result is `'not-told'`, and calling this again sends the news again.
 * Rejects, changing nothing, for a group this client does not hold the origin
 * of, and for its own group: a creator cannot leave.
 */
export async function leaveGroup({
    gate,
    identity,
    selfRecipientId,
    groupId,
    transport,
}: LeaveGroupArgs): Promise<LeaveOutcome> {
    const origin = await loadGroupOrigin(gate, groupId);
    if (origin === null) throw new Error('unknown group');
    if (origin.creatorId === selfRecipientId) throw new Error('the creator of a group cannot leave it');

    const recordId = groupLeftRecordId(groupId);
    const already = await loadLeftGroup(gate, groupId);
    const left: LeftGroup = already ?? { version: 1, revision: origin.revision, isCreatorTold: false };
    if (already === null) await gate.put(LEFT_STORE, recordId, left);

    // The creator believes a leave only with the invitation its sender joined by.
    const inviteId = lastAnsweredInviteId(await loadInviteState(gate), groupId);
    if (inviteId === null) return 'not-told';
    try {
        await sendGroupControl(identity, origin.creatorId, { type: 'leave', groupId, inviteId }, transport);
    } catch {
        return 'not-told';
    }
    await gate.put(LEFT_STORE, recordId, { ...left, isCreatorTold: true });
    return 'told';
}
