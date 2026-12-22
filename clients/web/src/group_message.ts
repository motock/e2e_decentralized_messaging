/**
 * Sending and checking a signed group message.
 *
 * `group_wire.ts` says what the bytes are; this module adds the checks that
 * make a received frame believable:
 *
 *  1. the sending device signed the frame (`openGroupFrame`);
 *  2. that device belongs to a member of the group (`findFrameSender`);
 *  3. the text inside the encryption names the same author and group as the
 *     frame (`readGroupPayload`), because a member can sign another member's
 *     ciphertext as their own.
 *
 * A frame that fails any of them is dropped by the caller. Nothing here
 * repairs or guesses.
 */

import {
    sign_group_frame,
    verify_group_frame,
    IdentityHandle,
} from '../../../core/bindings/wasm/pkg/index.js';
import type { HeldDeviceList } from './group_recipients';
import {
    decodeGroupFrame,
    decodeGroupPayload,
    encodeGroupFrame,
    groupIdToBytes,
    type GroupFrame,
    type GroupPayload,
} from './group_wire';

/** A group member as the sender check needs it. */
export interface FrameSenderCandidate {
    /** The member's account: its recipient ID. */
    recipientId: string;
    /** The identity key of the member's primary device. */
    publicBytes: Uint8Array;
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
    return a.length === b.length && a.every((byte, i) => byte === b[i]);
}

/** Sign a group ciphertext as `identity` and wrap it in a group frame. */
export function signGroupFrame(
    identity: InstanceType<typeof IdentityHandle>,
    groupId: string,
    ciphertext: Uint8Array,
): Uint8Array {
    const signature = sign_group_frame(identity, groupIdToBytes(groupId), ciphertext);
    return encodeGroupFrame({ groupId, senderKey: identity.public_bytes(), signature, ciphertext });
}

/**
 * Read a group frame and check its signature. Null when the bytes are not a
 * group frame or the signature is not the named sender's over this group ID
 * and ciphertext. The sender is proven to hold the key; whether that key
 * belongs to a member is `findFrameSender`'s question.
 */
export function openGroupFrame(bytes: Uint8Array): GroupFrame | null {
    const frame = decodeGroupFrame(bytes);
    if (frame === null) return null;
    try {
        verify_group_frame(frame.senderKey, groupIdToBytes(frame.groupId), frame.ciphertext, frame.signature);
    } catch {
        return null;
    }
    return frame;
}

/**
 * The member whose device sent a frame: the member whose primary key is
 * `senderKey`, or else the one member whose verified device list holds it.
 *
 * A primary key is the member's own recipient ID, so it wins over any list. A
 * device list is signed by its account, not by the devices it names, so a
 * member can list a key that is not theirs: such a claim never takes a
 * primary device away from its owner, and a key two lists claim is no one's.
 */
export function findFrameSender<Member extends FrameSenderCandidate>(
    senderKey: Uint8Array,
    members: ReadonlyArray<Member>,
    heldLists: ReadonlyMap<string, HeldDeviceList>,
): Member | null {
    const primaryOwner = members.find((member) => bytesEqual(member.publicBytes, senderKey));
    if (primaryOwner !== undefined) return primaryOwner;
    const listOwners = members.filter((member) =>
        (heldLists.get(member.recipientId)?.devices ?? []).some((device) => bytesEqual(device.identityKey, senderKey)),
    );
    return listOwners.length === 1 ? listOwners[0] : null;
}

/**
 * Read what a frame's ciphertext decrypted to. Null unless it is a group
 * payload that names the frame's own sender and group.
 */
export function readGroupPayload(frame: GroupFrame, plaintext: Uint8Array): GroupPayload | null {
    const payload = decodeGroupPayload(plaintext);
    if (payload === null) return null;
    if (payload.groupId !== frame.groupId || !bytesEqual(payload.senderKey, frame.senderKey)) return null;
    return payload;
}
