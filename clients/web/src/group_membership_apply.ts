import { group_add_member, type GroupHandle } from '../../../core/bindings/wasm/pkg/index.js';
import type { PublishedMembers } from './group_membership';
import { recipientIdToPublicBytes } from './identity';

/** A member of a group as the group view holds it. */
export interface HeldMember {
    recipientId: string;
    publicBytes: Uint8Array;
}

/**
 * What has to change for a group to match the creator's member list:
 * recipient IDs to add and to remove. `heldIds` are the other members this
 * client holds; the list names this client too, so it is never added.
 *
 * Null when the list does not name this client. That list says this client
 * was removed, and a removed client does not go on changing a group it is no
 * longer in.
 */
export function membershipChanges(
    published: PublishedMembers,
    selfRecipientId: string,
    heldIds: string[],
): { add: string[]; remove: string[] } | null {
    if (!published.members.includes(selfRecipientId)) return null;
    return {
        add: published.members.filter((id) => id !== selfRecipientId && !heldIds.includes(id)),
        remove: heldIds.filter((id) => !published.members.includes(id)),
    };
}

/**
 * The group and its members brought in line with the creator's list, or null
 * when nothing has to change. A person is added under the key their recipient
 * ID is; `removeFromGroup` takes a person, and every key held for them, out
 * of the group handle.
 */
export function withPublishedMembers(
    published: PublishedMembers,
    selfRecipientId: string,
    group: GroupHandle,
    members: HeldMember[],
    removeFromGroup: (group: GroupHandle, member: HeldMember) => GroupHandle,
): { group: GroupHandle; members: HeldMember[]; added: string[] } | null {
    const changes = membershipChanges(published, selfRecipientId, members.map((member) => member.recipientId));
    if (changes === null || (changes.add.length === 0 && changes.remove.length === 0)) return null;

    let updatedGroup = group;
    for (const member of members.filter((held) => changes.remove.includes(held.recipientId))) {
        updatedGroup = removeFromGroup(updatedGroup, member);
    }
    const updatedMembers = members.filter((held) => !changes.remove.includes(held.recipientId));
    for (const recipientId of changes.add) {
        const publicBytes = recipientIdToPublicBytes(recipientId);
        if (publicBytes === null) continue;
        updatedGroup = group_add_member(updatedGroup, publicBytes);
        updatedMembers.push({ recipientId, publicBytes });
    }
    return { group: updatedGroup, members: updatedMembers, added: changes.add };
}
