/**
 * Storage for the groups a client holds.
 *
 * A client can be in several groups. Each has a random ID and a name, and is
 * kept as two records: its state (membership and sender-key ratchet, see
 * `group_state.ts`) and its message history. One index record lists the groups
 * and says which is open.
 *
 * Everything read here comes back from StorageGate: encrypted at rest, but
 * still data this process did not produce in this session, so the index is
 * validated on the way in. An unusable entry is dropped, never repaired by
 * guessing, and a group ID is checked before it is used to build a record id.
 */

import type { StorageGate } from './storage';

/** The most groups one client keeps. */
export const MAX_GROUPS = 64;

/** The longest group name, in characters, after trimming. */
export const MAX_GROUP_NAME_LENGTH = 64;

/** The name given to the single unnamed group an older build stored. */
const MIGRATED_GROUP_NAME = 'Group';

const INDEX_STORE = 'session' as const;
const INDEX_RECORD_ID = 'group-index';
const STATE_STORE = 'session' as const;
const MESSAGES_STORE = 'messages' as const;

/** Where builds before the index kept their one group. */
const LEGACY_STATE_RECORD_ID = 'group-state';
const LEGACY_MESSAGES_RECORD_ID = 'group-messages';

export interface GroupEntry {
    /** 32 lowercase hex characters, chosen at random by the group's creator. */
    id: string;
    name: string;
    /** Milliseconds since the epoch; 0 when unknown. */
    createdAt: number;
}

export interface GroupIndex {
    version: 1;
    groups: GroupEntry[];
    /** The open group; always one of `groups`, or null when there are none. */
    activeId: string | null;
}

const emptyIndex = (): GroupIndex => ({ version: 1, groups: [], activeId: null });

/** A fresh random group ID: 16 random bytes as 32 lowercase hex characters. */
export function newGroupId(): string {
    const bytes = crypto.getRandomValues(new Uint8Array(16));
    return Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join('');
}

export function isGroupId(value: unknown): value is string {
    return typeof value === 'string' && /^[0-9a-f]{32}$/.test(value);
}

/**
 * Characters a group name may not contain. A name is chosen by whoever creates
 * the group and is shown to the people invited at the moment they decide
 * whether to trust the invitation, so it must read as exactly what it is.
 *
 *  - C0/C1 controls and DEL: line breaks and terminal or markup escapes.
 *  - U+061C, U+200E/U+200F, U+202A-U+202E, U+2066-U+2069 (bidi marks,
 *    embeddings, overrides, isolates): reorder the text around the name.
 *  - U+00AD, U+034F, U+180E, U+200B-U+200D, U+2060-U+2065, U+FEFF
 *    (invisible): let two different names look the same. This includes the
 *    zero-width joiner, so joined emoji sequences are refused too.
 *  - U+115F, U+1160, U+3164, U+FFA0 (blank fillers): a name that shows as
 *    nothing.
 *  - U+2028/U+2029 (line and paragraph separators).
 *  - Lone surrogates: not text, and they do not survive encoding.
 *  - Every other character Unicode marks as ignorable by default (tag
 *    characters, variation selectors and the rest): drawn as nothing, so two
 *    different names look the same. This refuses the few emoji that are only
 *    emoji with a variation selector after them.
 *  - U+2800 (the Braille pattern with no dots) and U+FFF9-U+FFFB
 *    (interlinear annotation marks): also drawn as nothing.
 */
const FORBIDDEN_NAME_CHARS =
    /[\u0000-\u001f\u007f-\u009f\u00ad\u034f\u061c\u115f\u1160\u180e\u200b-\u200f\u2028-\u202e\u2060-\u2069\u2800\u3164\ufeff\uffa0\ufff9-\ufffb]|\p{Cs}|\p{Default_Ignorable_Code_Point}/u;

/**
 * The name in its stored form (trimmed, composed), or an error.
 */
export function validatedGroupName(raw: unknown): string {
    if (typeof raw !== 'string') throw new Error('invalid group name');
    if (FORBIDDEN_NAME_CHARS.test(raw)) throw new Error('invalid group name');
    const name = raw.normalize('NFC').trim();
    if (name.length === 0 || name.length > MAX_GROUP_NAME_LENGTH) throw new Error('invalid group name');
    return name;
}

/**
 * Read a stored index, dropping what cannot be used.
 *
 * A dropped group costs the user sight of that group; it never points the
 * client at another group's records, because a group is only reachable through
 * a well-formed ID that appears once.
 */
export function validatedGroupIndex(raw: unknown): GroupIndex {
    if (typeof raw !== 'object' || raw === null) return emptyIndex();
    const { version, groups, activeId } = raw as { version?: unknown; groups?: unknown; activeId?: unknown };
    if (version !== 1 || !Array.isArray(groups)) return emptyIndex();

    const kept: GroupEntry[] = [];
    const seen = new Set<string>();
    for (const entry of groups) {
        if (kept.length === MAX_GROUPS) break;
        if (typeof entry !== 'object' || entry === null) continue;
        const { id, name, createdAt } = entry as { id?: unknown; name?: unknown; createdAt?: unknown };
        if (!isGroupId(id) || seen.has(id)) continue;
        let validName: string;
        try {
            validName = validatedGroupName(name);
        } catch {
            continue;
        }
        seen.add(id);
        kept.push({
            id,
            name: validName,
            createdAt: typeof createdAt === 'number' && Number.isSafeInteger(createdAt) && createdAt >= 0 ? createdAt : 0,
        });
    }

    const active = isGroupId(activeId) && seen.has(activeId) ? activeId : (kept[0]?.id ?? null);
    return { version: 1, groups: kept, activeId: active };
}

/** The id of a group's state record. Throws on a malformed group ID. */
export function groupStateRecordId(groupId: string): string {
    if (!isGroupId(groupId)) throw new Error('unknown group');
    return `group-state:${groupId}`;
}

/** The id of a group's message-history record. Throws on a malformed group ID. */
export function groupMessagesRecordId(groupId: string): string {
    if (!isGroupId(groupId)) throw new Error('unknown group');
    return `group-messages:${groupId}`;
}

/**
 * Move the one group an older build stored under a new ID.
 *
 * Order matters if the page closes part-way: the copies are written first and
 * the index last, so until the index exists the old records are still the
 * truth and the move simply runs again. The old records are overwritten with
 * null only after the index is stored, so the ratchet state is never the only
 * copy in a place nothing reads, and is not kept twice afterwards.
 */
async function migrateLegacyGroup(gate: StorageGate): Promise<GroupIndex> {
    const legacyState = await gate.get(STATE_STORE, LEGACY_STATE_RECORD_ID);
    if (legacyState === null) return emptyIndex();
    const legacyMessages = await gate.get(MESSAGES_STORE, LEGACY_MESSAGES_RECORD_ID);

    const group: GroupEntry = { id: newGroupId(), name: MIGRATED_GROUP_NAME, createdAt: Date.now() };
    await gate.put(STATE_STORE, groupStateRecordId(group.id), legacyState);
    if (legacyMessages !== null) {
        await gate.put(MESSAGES_STORE, groupMessagesRecordId(group.id), legacyMessages);
    }
    const index: GroupIndex = { version: 1, groups: [group], activeId: group.id };
    await gate.put(INDEX_STORE, INDEX_RECORD_ID, index);

    await gate.put(STATE_STORE, LEGACY_STATE_RECORD_ID, null);
    if (legacyMessages !== null) {
        await gate.put(MESSAGES_STORE, LEGACY_MESSAGES_RECORD_ID, null);
    }
    return index;
}

/**
 * The groups this client holds. With no index stored yet, a group left by an
 * older build is moved under a new ID first; a fresh database yields an empty
 * index and nothing is written.
 */
export async function loadGroupIndex(gate: StorageGate): Promise<GroupIndex> {
    const stored = await gate.get(INDEX_STORE, INDEX_RECORD_ID);
    if (stored === null) return migrateLegacyGroup(gate);
    return validatedGroupIndex(stored);
}

/**
 * Add a group, make it the open one, and store the index.
 *
 * The ID is fresh unless the caller already chose one: a caller that must act
 * on the group before this resolves picks the ID with `newGroupId` first.
 */
export async function addGroup(
    gate: StorageGate,
    name: string,
    id: string = newGroupId(),
): Promise<{ group: GroupEntry; index: GroupIndex }> {
    const validName = validatedGroupName(name);
    if (!isGroupId(id)) throw new Error('unknown group');
    const current = await loadGroupIndex(gate);
    if (current.groups.length >= MAX_GROUPS) throw new Error('too many groups');
    if (current.groups.some((group) => group.id === id)) throw new Error('group already exists');

    const group: GroupEntry = { id, name: validName, createdAt: Date.now() };
    const index: GroupIndex = { version: 1, groups: [...current.groups, group], activeId: group.id };
    await gate.put(INDEX_STORE, INDEX_RECORD_ID, index);
    return { group, index };
}

/** Make a group this client holds the open one, and store that. */
export async function setActiveGroup(gate: StorageGate, groupId: string): Promise<GroupIndex> {
    const current = await loadGroupIndex(gate);
    if (!isGroupId(groupId) || !current.groups.some((group) => group.id === groupId)) {
        throw new Error('unknown group');
    }
    const index: GroupIndex = { ...current, activeId: groupId };
    await gate.put(INDEX_STORE, INDEX_RECORD_ID, index);
    return index;
}

/**
 * Give a group this client holds a new ID, moving its records.
 *
 * A group made before group IDs were derived from their creator's key has a
 * random ID nobody else can check, and gets a derived one before its first
 * invitation. The order is the one `migrateLegacyGroup` uses, for the same
 * reason: the copies are written first and the index last, so until the index
 * names the new ID the old records are still the truth and the move can simply
 * run again; the old records are overwritten with null only after that.
 */
export async function replaceGroupId(gate: StorageGate, oldId: string, newId: string): Promise<GroupIndex> {
    if (!isGroupId(oldId) || !isGroupId(newId)) throw new Error('unknown group');
    const current = await loadGroupIndex(gate);
    if (!current.groups.some((group) => group.id === oldId)) throw new Error('unknown group');
    if (current.groups.some((group) => group.id === newId)) throw new Error('group already exists');

    const state = await gate.get(STATE_STORE, groupStateRecordId(oldId));
    const messages = await gate.get(MESSAGES_STORE, groupMessagesRecordId(oldId));
    if (state !== null) await gate.put(STATE_STORE, groupStateRecordId(newId), state);
    if (messages !== null) await gate.put(MESSAGES_STORE, groupMessagesRecordId(newId), messages);

    const index: GroupIndex = {
        version: 1,
        groups: current.groups.map((group) => (group.id === oldId ? { ...group, id: newId } : group)),
        activeId: current.activeId === oldId ? newId : current.activeId,
    };
    await gate.put(INDEX_STORE, INDEX_RECORD_ID, index);

    if (state !== null) await gate.put(STATE_STORE, groupStateRecordId(oldId), null);
    if (messages !== null) await gate.put(MESSAGES_STORE, groupMessagesRecordId(oldId), null);
    return index;
}
