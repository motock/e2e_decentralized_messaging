/**
 * Group mail that arrived before this client joined the group it names.
 *
 * Every group's mail arrives in the same mailbox, and picking a message up
 * removes it from the relay. A person who is invited to a group is sent its
 * messages from that moment, so the open group's receive loop can pick up
 * mail for a group whose invitation is still waiting for an answer. That mail
 * is kept here, still sealed, and handed back to the receive loop once the
 * group is one this client holds. Nothing is read or believed while it waits:
 * every check is made when it is handed back.
 *
 * Mail for a group this client neither holds nor is invited to is not kept.
 */

import { bytesToBase64 } from './base64';
import { loadInviteState } from './group_invites';
import { isGroupId, loadGroupIndex } from './group_store';
import type { StorageGate } from './storage';

/** The most messages kept waiting for one group; later ones are not kept. */
export const MAX_HELD_PER_GROUP = 32;

/** What the user is told when mail arrives for a group this client is neither in nor invited to. */
export const NOT_JOINED_NOTICE = 'A message arrived for a group this device has not joined. It was not read.';

const HELD_STORE = 'session' as const;
const HELD_RECORD_ID = 'group-held-mail';

interface HeldEnvelope {
    groupId: string;
    /** The sealed envelope as the relay delivered it, in base64. */
    envelope: string;
}

function validatedHeld(raw: unknown): HeldEnvelope[] {
    const held = (raw as { held?: unknown } | null)?.held;
    if (!Array.isArray(held)) return [];
    return held.filter(
        (entry): entry is HeldEnvelope =>
            typeof entry === 'object' &&
            entry !== null &&
            isGroupId((entry as HeldEnvelope).groupId) &&
            typeof (entry as HeldEnvelope).envelope === 'string',
    );
}

function envelopeBytes(encoded: string): Uint8Array | null {
    try {
        return Uint8Array.from(atob(encoded), (char) => char.charCodeAt(0));
    } catch {
        return null;
    }
}

const loadHeld = async (gate: StorageGate) => validatedHeld(await gate.get(HELD_STORE, HELD_RECORD_ID));
const saveHeld = (gate: StorageGate, held: HeldEnvelope[]) => gate.put(HELD_STORE, HELD_RECORD_ID, { version: 1, held });

const changes = new WeakMap<StorageGate, Promise<unknown>>();

/** Run `change` after every earlier change to the same store has finished. */
function inTurn<Result>(gate: StorageGate, change: () => Promise<Result>): Promise<Result> {
    const result = (changes.get(gate) ?? Promise.resolve()).then(change);
    changes.set(
        gate,
        result.catch(() => {}),
    );
    return result;
}

/**
 * Keep a sealed envelope for a group this client does not hold.
 *
 * `'held'` when it is kept (or already was). `'not-invited'` when no
 * invitation to that group is waiting for an answer, and `'full'` when as
 * many as are kept for one group are already waiting: either way it is not
 * kept. Rejects when it could not be stored.
 */
export function holdGroupMail(
    gate: StorageGate,
    groupId: string,
    envelope: Uint8Array,
): Promise<'held' | 'not-invited' | 'full'> {
    return inTurn(gate, async () => {
        const invites = await loadInviteState(gate);
        if (!invites.pending.some((invite) => invite.groupId === groupId)) return 'not-invited';
        const held = await loadHeld(gate);
        const encoded = bytesToBase64(envelope);
        if (held.some((entry) => entry.envelope === encoded)) return 'held';
        if (held.filter((entry) => entry.groupId === groupId).length >= MAX_HELD_PER_GROUP) return 'full';
        await saveHeld(gate, [...held, { groupId, envelope: encoded }]);
        return 'held';
    });
}

/**
 * Take the oldest kept envelope whose group this client now holds, or null
 * when there is none. What is taken is no longer kept. Envelopes for a group
 * this client neither holds nor is still invited to are forgotten on the way.
 */
export function takeHeldGroupMail(gate: StorageGate): Promise<Uint8Array | null> {
    return inTurn(gate, async () => {
        const held = await loadHeld(gate);
        if (held.length === 0) return null;
        const [index, invites] = await Promise.all([loadGroupIndex(gate), loadInviteState(gate)]);
        const isHeldGroup = (groupId: string) => index.groups.some((group) => group.id === groupId);
        const isInvited = (groupId: string) => invites.pending.some((invite) => invite.groupId === groupId);
        const wanted = held.filter((entry) => isHeldGroup(entry.groupId) || isInvited(entry.groupId));
        const taken = wanted.find((entry) => isHeldGroup(entry.groupId));
        const kept = wanted.filter((entry) => entry !== taken);
        if (kept.length !== held.length) await saveHeld(gate, kept);
        return taken === undefined ? null : envelopeBytes(taken.envelope);
    });
}
