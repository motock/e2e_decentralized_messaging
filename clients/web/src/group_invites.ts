/**
 * Group invitations: which ones this client has received and sent, and what
 * became of them.
 *
 * An invitation arrives as a control message in 1:1 mail (see
 * `group_control.ts`). That module says what the bytes are; this one decides
 * whether an invitation is believable and keeps track of it:
 *
 *  - received and waiting for the user to join or decline (`pending`),
 *  - already answered, so a replayed copy is not shown again (`answered`),
 *  - sent by this client to someone else, and whether they joined (`sent`).
 *
 * Who sent a control message is the device the 1:1 session authenticated,
 * never a field of the message. An invitation is believed only when its group
 * ID is the one that device's key and the invitation's salt derive, so nobody
 * but the creator can invite to a group. Invitations are therefore accepted
 * from a creator's primary device only: a linked device has its own key.
 *
 * Everything loaded from storage is validated on the way in, and an unusable
 * entry is dropped, never repaired. The functions that change the state return
 * a new state, or the same object when there is nothing to change.
 */

import { derive_group_id } from '../../../core/bindings/wasm/pkg/index.js';
import { bytesToBase64 } from './base64';
import type { GroupControl } from './group_control';
import { isGroupId, validatedGroupName } from './group_store';
import { groupIdFromBytes, groupIdToBytes, isGroupRevision, isIdentityKey } from './group_wire';
import type { StorageGate } from './storage';

/** The most invitations kept waiting for an answer. */
export const MAX_PENDING_INVITES = 16;

/** The most answered invitations remembered; the oldest is forgotten first. */
export const MAX_ANSWERED_INVITES = 256;

/** The most invitations this client keeps track of having sent. */
export const MAX_SENT_INVITES = 1024;

/** The most members an invitation may name (as `group_control.ts` allows). */
const MAX_MEMBERS = 64;

const INVITES_STORE = 'session' as const;
const INVITES_RECORD_ID = 'group-invites';

/** An invitation this client received and has not answered. */
export interface PendingInvite {
    groupId: string;
    /** With the creator's key, what the group ID is derived from. */
    salt: string;
    inviteId: string;
    revision: number;
    name: string;
    /** Recipient IDs of everyone in the group at this revision. */
    members: string[];
    /** The recipient ID of the device that sent it: the group's creator. */
    creatorId: string;
    /** Milliseconds since the epoch. */
    receivedAt: number;
}

/** An invitation this client sent, and what the invited person did. */
export interface SentInvite {
    groupId: string;
    recipientId: string;
    inviteId: string;
    /** `left`: they told this client they left, and are still to be taken out of the group. */
    status: 'invited' | 'joined' | 'declined' | 'left';
}

export interface InviteState {
    version: 1;
    pending: PendingInvite[];
    /** `groupId:inviteId` of every invitation answered, oldest first. */
    answered: string[];
    sent: SentInvite[];
}

const emptyState = (): InviteState => ({ version: 1, pending: [], answered: [], sent: [] });

const answeredKey = (groupId: string, inviteId: string) => `${groupId}:${inviteId}`;

/** True for the canonical base64 of an identity key: a recipient ID. */
function isRecipientId(value: unknown): value is string {
    if (typeof value !== 'string') return false;
    let binary: string;
    try {
        binary = atob(value);
    } catch {
        return false;
    }
    if (!isIdentityKey(Uint8Array.from(binary, (char) => char.charCodeAt(0)))) return false;
    return btoa(binary) === value;
}

function isMemberList(value: unknown): value is string[] {
    if (!Array.isArray(value) || value.length === 0 || value.length > MAX_MEMBERS) return false;
    return value.every(isRecipientId) && new Set(value).size === value.length;
}

/**
 * The ID of the group the device holding `creatorKey` creates with `salt`, or
 * null when either is malformed.
 */
export function creatorGroupId(creatorKey: Uint8Array, salt: string): string | null {
    if (!isGroupId(salt)) return null;
    try {
        return groupIdFromBytes(derive_group_id(creatorKey, groupIdToBytes(salt)));
    } catch {
        return null;
    }
}

/**
 * The invitation a control message carries, if this client should believe it.
 *
 * `senderKey` is the identity key the 1:1 session authenticated for the
 * message. The invitation is refused unless that key and the salt derive the
 * group ID (only the creator can do that), and unless the member list names
 * both the sender and this client.
 */
export function inviteFromControl(
    control: GroupControl,
    senderKey: Uint8Array,
    selfRecipientId: string,
    now: number,
): PendingInvite | null {
    if (control.type !== 'invite') return null;
    if (creatorGroupId(senderKey, control.salt) !== control.groupId) return null;
    const creatorId = bytesToBase64(senderKey);
    if (creatorId === selfRecipientId) return null;
    if (!control.members.includes(creatorId) || !control.members.includes(selfRecipientId)) return null;
    return {
        groupId: control.groupId,
        salt: control.salt,
        inviteId: control.inviteId,
        revision: control.revision,
        name: control.name,
        members: [...control.members],
        creatorId,
        receivedAt: now,
    };
}

/**
 * The state after an invitation arrives. `heldGroupIds` are the groups this
 * client is already in. One invitation is kept per group: a later revision
 * replaces the one waiting, anything else for that group is ignored.
 */
export function withReceivedInvite(state: InviteState, invite: PendingInvite, heldGroupIds: string[]): InviteState {
    if (heldGroupIds.includes(invite.groupId)) return state;
    if (state.answered.includes(answeredKey(invite.groupId, invite.inviteId))) return state;
    const waiting = state.pending.find((pending) => pending.groupId === invite.groupId);
    if (waiting !== undefined) {
        if (invite.revision <= waiting.revision) return state;
        return { ...state, pending: state.pending.map((pending) => (pending === waiting ? invite : pending)) };
    }
    if (state.pending.length >= MAX_PENDING_INVITES) return state;
    return { ...state, pending: [...state.pending, invite] };
}

/** The state after this client joined or declined an invitation. */
export function withAnsweredInvite(state: InviteState, groupId: string, inviteId: string): InviteState {
    const key = answeredKey(groupId, inviteId);
    const answered = [...state.answered.filter((entry) => entry !== key), key].slice(-MAX_ANSWERED_INVITES);
    return {
        ...state,
        pending: state.pending.filter((pending) => !(pending.groupId === groupId && pending.inviteId === inviteId)),
        answered,
    };
}

/**
 * The state after this client invited `recipientId` to a group. A person has
 * one invitation per group: a new one replaces the old.
 */
export function withSentInvite(state: InviteState, groupId: string, recipientId: string, inviteId: string): InviteState {
    const others = state.sent.filter((sent) => !(sent.groupId === groupId && sent.recipientId === recipientId));
    if (others.length >= MAX_SENT_INVITES) throw new Error('too many invitations');
    return { ...state, sent: [...others, { groupId, recipientId, inviteId, status: 'invited' }] };
}

/**
 * The state after `senderRecipientId` answered an invitation. The answer
 * counts only when the group, the invite ID and the sender are all the ones
 * this client invited, and only once: an invite ID alone proves nothing,
 * because the creator sent it to that one person and they may pass it on.
 */
export function withAnswer(state: InviteState, control: GroupControl, senderRecipientId: string): InviteState {
    if (control.type !== 'join' && control.type !== 'decline') return state;
    const sent = state.sent.find(
        (entry) =>
            entry.groupId === control.groupId &&
            entry.inviteId === control.inviteId &&
            entry.recipientId === senderRecipientId,
    );
    if (sent === undefined || sent.status !== 'invited') return state;
    const status = control.type === 'join' ? 'joined' : 'declined';
    return { ...state, sent: state.sent.map((entry) => (entry === sent ? { ...entry, status } : entry)) };
}

/**
 * The state after `senderRecipientId` said they left a group. It counts on
 * the same terms as an answer: the group, the invite ID and the sender are
 * the ones this client invited. Someone still shown as invited may leave too:
 * the message saying they joined may never have arrived. Someone who declined
 * was never in the group and cannot leave it.
 */
export function withLeave(state: InviteState, control: GroupControl, senderRecipientId: string): InviteState {
    if (control.type !== 'leave') return state;
    const sent = state.sent.find(
        (entry) =>
            entry.groupId === control.groupId &&
            entry.inviteId === control.inviteId &&
            entry.recipientId === senderRecipientId,
    );
    if (sent === undefined || (sent.status !== 'invited' && sent.status !== 'joined')) return state;
    return { ...state, sent: state.sent.map((entry) => (entry === sent ? { ...entry, status: 'left' } : entry)) };
}

/** The state without the invitation this client sent with `inviteId` for a group. */
export function withoutSentInvite(state: InviteState, groupId: string, inviteId: string): InviteState {
    const sent = state.sent.filter((entry) => !(entry.groupId === groupId && entry.inviteId === inviteId));
    return sent.length === state.sent.length ? state : { ...state, sent };
}

function validatedPendingInvite(raw: unknown): PendingInvite | null {
    if (typeof raw !== 'object' || raw === null) return null;
    const { groupId, salt, inviteId, revision, name, members, creatorId, receivedAt } = raw as Record<string, unknown>;
    if (!isGroupId(groupId) || !isGroupId(salt) || !isGroupId(inviteId)) return null;
    if (!isGroupRevision(revision) || !isMemberList(members)) return null;
    if (!isRecipientId(creatorId) || !members.includes(creatorId)) return null;
    if (typeof receivedAt !== 'number' || !Number.isSafeInteger(receivedAt) || receivedAt < 0) return null;
    let validName: string;
    try {
        validName = validatedGroupName(name);
    } catch {
        return null;
    }
    if (validName !== name) return null;
    return { groupId, salt, inviteId, revision, name: validName, members: [...members], creatorId, receivedAt };
}

function validatedSentInvite(raw: unknown): SentInvite | null {
    if (typeof raw !== 'object' || raw === null) return null;
    const { groupId, recipientId, inviteId, status } = raw as Record<string, unknown>;
    if (!isGroupId(groupId) || !isGroupId(inviteId) || !isRecipientId(recipientId)) return null;
    if (status !== 'invited' && status !== 'joined' && status !== 'declined' && status !== 'left') return null;
    return { groupId, recipientId, inviteId, status };
}

/** Read a stored state, dropping what cannot be used. */
export function validatedInviteState(raw: unknown): InviteState {
    if (typeof raw !== 'object' || raw === null) return emptyState();
    const { version, pending, answered, sent } = raw as Record<string, unknown>;
    if (version !== 1) return emptyState();

    const keptPending: PendingInvite[] = [];
    for (const entry of Array.isArray(pending) ? pending : []) {
        if (keptPending.length === MAX_PENDING_INVITES) break;
        const invite = validatedPendingInvite(entry);
        if (invite === null || keptPending.some((kept) => kept.groupId === invite.groupId)) continue;
        keptPending.push(invite);
    }

    const keptAnswered = (Array.isArray(answered) ? answered : [])
        .filter((entry): entry is string => {
            if (typeof entry !== 'string') return false;
            const [groupId, inviteId, ...rest] = entry.split(':');
            return rest.length === 0 && isGroupId(groupId) && isGroupId(inviteId);
        })
        .slice(-MAX_ANSWERED_INVITES);

    const keptSent: SentInvite[] = [];
    for (const entry of Array.isArray(sent) ? sent : []) {
        if (keptSent.length === MAX_SENT_INVITES) break;
        const invite = validatedSentInvite(entry);
        if (invite === null) continue;
        if (keptSent.some((kept) => kept.groupId === invite.groupId && kept.recipientId === invite.recipientId)) continue;
        keptSent.push(invite);
    }

    return { version: 1, pending: keptPending, answered: keptAnswered, sent: keptSent };
}

/** The invitations this client holds; empty when nothing was stored. */
export async function loadInviteState(gate: StorageGate): Promise<InviteState> {
    return validatedInviteState(await gate.get(INVITES_STORE, INVITES_RECORD_ID));
}

export async function saveInviteState(gate: StorageGate, state: InviteState): Promise<void> {
    await gate.put(INVITES_STORE, INVITES_RECORD_ID, state);
}

const updates = new WeakMap<StorageGate, Promise<unknown>>();

/**
 * Change the stored state and resolve with the result. Changes to one store
 * run one at a time, in the order they were asked for, so an invitation being
 * sent and an answer arriving cannot overwrite each other. Nothing is written
 * when `change` returns the state it was given.
 */
export function updateInviteState(
    gate: StorageGate,
    change: (state: InviteState) => InviteState,
): Promise<InviteState> {
    const run = async () => {
        const state = await loadInviteState(gate);
        const next = change(state);
        if (next !== state) await saveInviteState(gate, next);
        return next;
    };
    const result = (updates.get(gate) ?? Promise.resolve()).then(run);
    updates.set(
        gate,
        result.catch(() => {}),
    );
    return result;
}
