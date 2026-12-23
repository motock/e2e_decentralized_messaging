/**
 * Group mail for a group that is not the open one.
 *
 * Every group's mail arrives in the same mailbox, and picking a message up
 * removes it from the relay. The open group's receive loop therefore also
 * picks up mail for the other groups this client holds. That mail is checked
 * against the group it names, exactly as the open group checks its own, and
 * stored with that group's messages, to be read when the group is opened.
 */

import { group_decrypt, type GroupHandle, type IdentityHandle } from '../../../core/bindings/wasm/pkg/index.js';
import { loadLeftGroup } from './group_leave';
import { findFrameSender, readGroupPayload } from './group_message';
import { validatedHeldDeviceLists } from './group_state';
import { groupMessagesRecordId, groupStateRecordId, loadGroupIndex } from './group_store';
import type { GroupFrame, GroupPayload } from './group_wire';
import { isIdentityKey } from './group_wire';
import type { StorageGate } from './storage';

const STATE_STORE = 'session' as const;
const MESSAGES_STORE = 'messages' as const;

/** A member of a stored group. */
export interface StoredMember {
    recipientId: string;
    publicBytes: Uint8Array;
}

/** A verified message for a group that is not open: what it says, who sent it, and that group's members. */
export interface ClosedGroupMessage {
    payload: GroupPayload;
    sender: StoredMember;
    members: StoredMember[];
}

/** The members in a stored group record; entries that are not a recipient ID with an identity key are dropped. */
function storedMembers(record: unknown): StoredMember[] {
    const members = (record as { members?: unknown } | null)?.members;
    if (!Array.isArray(members)) return [];
    const kept: StoredMember[] = [];
    for (const member of members) {
        const { recipientId, publicBytes } = (member ?? {}) as { recipientId?: unknown; publicBytes?: unknown };
        if (typeof recipientId !== 'string' || !Array.isArray(publicBytes)) continue;
        const key = Uint8Array.from(publicBytes as number[]);
        if (isIdentityKey(key)) kept.push({ recipientId, publicBytes: key });
    }
    return kept;
}

/**
 * Check a signed frame that names a group other than the open one.
 *
 * `'not-held'` when this client holds no group with that ID. Null when it
 * does but the frame is not a message for it: the sender is not one of that
 * group's members, the ciphertext does not open for this client, or what it
 * opens to does not name the frame's own sender and group. Otherwise the
 * verified message.
 *
 * `group` only supplies the decryption: the key is wrapped for this client's
 * own identity inside the ciphertext, so any group handle opens it. Who may
 * write to the group is decided here, from that group's stored members.
 */
export async function openClosedGroupMessage(
    gate: StorageGate,
    frame: GroupFrame,
    group: InstanceType<typeof GroupHandle>,
    self: InstanceType<typeof IdentityHandle>,
): Promise<ClosedGroupMessage | 'not-held' | null> {
    const index = await loadGroupIndex(gate);
    if (!index.groups.some((held) => held.id === frame.groupId)) return 'not-held';
    // What is sent to a group this client left is not read.
    if ((await loadLeftGroup(gate, frame.groupId)) !== null) return null;

    const record = await gate.get(STATE_STORE, groupStateRecordId(frame.groupId));
    const members = storedMembers(record);
    const lists = validatedHeldDeviceLists((record as { deviceLists?: unknown } | null)?.deviceLists);
    const sender = findFrameSender(frame.senderKey, members, lists);
    if (sender === null) return null;

    let plaintext: Uint8Array;
    try {
        plaintext = group_decrypt(group, self, frame.ciphertext);
    } catch {
        return null;
    }
    const payload = readGroupPayload(frame, plaintext);
    return payload === null ? null : { payload, sender, members };
}

/**
 * Add `message` to the stored messages of `groupId`, unless that sender's
 * message with that ID is already there. Resolves true when it was added.
 */
export async function storeClosedGroupMessage<Message extends { messageId?: string; senderId?: string }>(
    gate: StorageGate,
    groupId: string,
    message: Message,
): Promise<boolean> {
    const recordId = groupMessagesRecordId(groupId);
    const stored = await gate.get(MESSAGES_STORE, recordId);
    const messages = Array.isArray(stored) ? (stored as Message[]) : [];
    if (messages.some((held) => held.messageId === message.messageId && held.senderId === message.senderId)) {
        return false;
    }
    await gate.put(MESSAGES_STORE, recordId, [...messages, message]);
    return true;
}
