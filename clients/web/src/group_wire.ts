/**
 * The bytes a group message is carried in.
 *
 * Two formats, one inside the other. Both travel inside layers that are
 * already encrypted, so neither is visible to a relay:
 *
 *  - A **group frame** goes inside the per-device seal:
 *    `0x47, version, group ID (16), sender key (33), signature (64), ciphertext`.
 *    The group ID tells a client that holds several groups which one the
 *    message belongs to. The signature, made by the sending device over the
 *    group ID, its own key and the ciphertext, is what proves which device
 *    delivered the frame: a group ciphertext alone can be built by anyone who
 *    knows the members' public keys.
 *
 *  - A **group payload** is what the group ciphertext decrypts to:
 *    `version, group ID (16), sender key (33), message ID (16), revision (4),
 *    sent time (8), UTF-8 text`, numbers big-endian. A member can sign another
 *    member's ciphertext as their own, so the signature does not say who wrote
 *    the text. The author names itself and the group here, under the
 *    encryption, and the receiver requires both to equal the frame's. The
 *    message ID is random and lets a receiver recognise a message it has
 *    already shown, however it is delivered again. The revision is the member
 *    list the author sent to, so a receiver can tell a stale sender.
 *
 * Nothing here checks a signature, a membership or a revision order: this
 * module only says what the bytes are. A group frame is only ever looked for
 * in group mail; typed 1:1 text could otherwise be made to look like one.
 * Everything decoded was written by another client. The decoders return null
 * for anything that is not exactly a well-formed message, and never repair or
 * guess.
 */

import { isGroupId } from './group_store';

const GROUP_FRAME_MARKER = 0x47;
const GROUP_FRAME_VERSION = 0x01;
const GROUP_PAYLOAD_VERSION = 0x01;
const GROUP_ID_BYTES = 16;
const IDENTITY_KEY_LENGTH = 33;
const IDENTITY_KEY_TYPE_BYTE = 0x05;
const SIGNATURE_LENGTH = 64;

const FRAME_SENDER_KEY_OFFSET = 2 + GROUP_ID_BYTES;
const FRAME_SIGNATURE_OFFSET = FRAME_SENDER_KEY_OFFSET + IDENTITY_KEY_LENGTH;

/** Everything in a group frame in front of the group ciphertext. */
export const GROUP_FRAME_HEADER_LENGTH = FRAME_SIGNATURE_OFFSET + SIGNATURE_LENGTH;

const PAYLOAD_SENDER_KEY_OFFSET = 1 + GROUP_ID_BYTES;
const PAYLOAD_MESSAGE_ID_OFFSET = PAYLOAD_SENDER_KEY_OFFSET + IDENTITY_KEY_LENGTH;
const PAYLOAD_REVISION_OFFSET = PAYLOAD_MESSAGE_ID_OFFSET + GROUP_ID_BYTES;
const PAYLOAD_SENT_AT_OFFSET = PAYLOAD_REVISION_OFFSET + 4;

/** Everything in a group payload in front of the text. */
export const GROUP_PAYLOAD_HEADER_LENGTH = PAYLOAD_SENT_AT_OFFSET + 8;

/** The highest member-list revision: it is carried as four bytes. */
export const MAX_GROUP_REVISION = 0xffffffff;

export interface GroupFrame {
    groupId: string;
    /** The sending device's serialized public identity key. */
    senderKey: Uint8Array;
    /** That device's signature over the group ID, its key and the ciphertext. */
    signature: Uint8Array;
    ciphertext: Uint8Array;
}

export interface GroupPayload {
    groupId: string;
    /** The serialized public identity key of the device that wrote the text. */
    senderKey: Uint8Array;
    /** Random, 16 bytes as 32 lowercase hex characters: names this message. */
    messageId: string;
    /** The revision of the member list the author sent this to. */
    revision: number;
    /** When the author sent it, in milliseconds since 1970, by the author's clock. */
    sentAt: number;
    text: string;
}

/** The 16 bytes a group ID names. */
export function groupIdToBytes(groupId: string): Uint8Array {
    if (!isGroupId(groupId)) throw new Error('invalid group id');
    return Uint8Array.from({ length: GROUP_ID_BYTES }, (_, i) => parseInt(groupId.slice(i * 2, i * 2 + 2), 16));
}

/** The group ID that names 16 bytes. */
export function groupIdFromBytes(bytes: Uint8Array): string {
    if (bytes.length !== GROUP_ID_BYTES) throw new Error('invalid group id');
    return Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join('');
}

/**
 * True for a serialized identity key in its one accepted encoding: 33 bytes,
 * the type byte, then a little-endian number below 2^255 - 19. Without the
 * range check one key could be written two ways and listed twice. Whether the
 * key is a usable curve point is checked in the core, where signatures are.
 */
export function isIdentityKey(bytes: Uint8Array): boolean {
    if (bytes.length !== IDENTITY_KEY_LENGTH || bytes[0] !== IDENTITY_KEY_TYPE_BYTE) return false;
    if (bytes[32] > 0x7f) return false;
    const isAtLeastModulus =
        bytes[32] === 0x7f && bytes[1] >= 0xed && bytes.subarray(2, 32).every((byte) => byte === 0xff);
    return !isAtLeastModulus;
}

/** True for text with no half of a surrogate pair on its own: text UTF-8 can carry. */
export function isWellFormedText(text: string): boolean {
    return !/\p{Cs}/u.test(text);
}

/** Write `value` as `byteCount` big-endian bytes at `offset`. */
function writeUint(bytes: Uint8Array, offset: number, byteCount: number, value: number): void {
    let rest = value;
    for (let i = byteCount - 1; i >= 0; i--) {
        bytes[offset + i] = rest % 256;
        rest = Math.floor(rest / 256);
    }
}

/** Read `byteCount` big-endian bytes at `offset`. */
function readUint(bytes: Uint8Array, offset: number, byteCount: number): number {
    return bytes.subarray(offset, offset + byteCount).reduce((value, byte) => value * 256 + byte, 0);
}

/** True for a member-list revision: a whole number from 1 to `MAX_GROUP_REVISION`. */
export function isGroupRevision(value: unknown): value is number {
    return typeof value === 'number' && Number.isInteger(value) && value >= 1 && value <= MAX_GROUP_REVISION;
}

/** Build a group frame from its parts. */
export function encodeGroupFrame(frame: GroupFrame): Uint8Array {
    const { groupId, senderKey, signature, ciphertext } = frame;
    if (
        !isGroupId(groupId) ||
        !isIdentityKey(senderKey) ||
        signature.length !== SIGNATURE_LENGTH ||
        ciphertext.length === 0
    ) {
        throw new Error('invalid group frame');
    }
    const bytes = new Uint8Array(GROUP_FRAME_HEADER_LENGTH + ciphertext.length);
    bytes[0] = GROUP_FRAME_MARKER;
    bytes[1] = GROUP_FRAME_VERSION;
    bytes.set(groupIdToBytes(groupId), 2);
    bytes.set(senderKey, FRAME_SENDER_KEY_OFFSET);
    bytes.set(signature, FRAME_SIGNATURE_OFFSET);
    bytes.set(ciphertext, GROUP_FRAME_HEADER_LENGTH);
    return bytes;
}

/**
 * Split a group frame into its parts. Null for anything else, which includes
 * group mail from a build that did not frame it: that mail is not readable by
 * this build. The signature is returned unchecked.
 */
export function decodeGroupFrame(bytes: Uint8Array): GroupFrame | null {
    if (bytes.length <= GROUP_FRAME_HEADER_LENGTH) return null;
    if (bytes[0] !== GROUP_FRAME_MARKER || bytes[1] !== GROUP_FRAME_VERSION) return null;
    const senderKey = bytes.slice(FRAME_SENDER_KEY_OFFSET, FRAME_SIGNATURE_OFFSET);
    if (!isIdentityKey(senderKey)) return null;
    return {
        groupId: groupIdFromBytes(bytes.subarray(2, FRAME_SENDER_KEY_OFFSET)),
        senderKey,
        signature: bytes.slice(FRAME_SIGNATURE_OFFSET, GROUP_FRAME_HEADER_LENGTH),
        ciphertext: bytes.slice(GROUP_FRAME_HEADER_LENGTH),
    };
}

/** Build what a group ciphertext encrypts: the text, with its author, group and identity. */
export function encodeGroupPayload(payload: GroupPayload): Uint8Array {
    const { groupId, senderKey, messageId, revision, sentAt, text } = payload;
    if (
        !isGroupId(groupId) ||
        !isIdentityKey(senderKey) ||
        !isGroupId(messageId) ||
        !isGroupRevision(revision) ||
        !Number.isSafeInteger(sentAt) ||
        sentAt < 0 ||
        !isWellFormedText(text)
    ) {
        throw new Error('invalid group payload');
    }
    const utf8 = new TextEncoder().encode(text);
    const bytes = new Uint8Array(GROUP_PAYLOAD_HEADER_LENGTH + utf8.length);
    bytes[0] = GROUP_PAYLOAD_VERSION;
    bytes.set(groupIdToBytes(groupId), 1);
    bytes.set(senderKey, PAYLOAD_SENDER_KEY_OFFSET);
    bytes.set(groupIdToBytes(messageId), PAYLOAD_MESSAGE_ID_OFFSET);
    writeUint(bytes, PAYLOAD_REVISION_OFFSET, 4, revision);
    writeUint(bytes, PAYLOAD_SENT_AT_OFFSET, 8, sentAt);
    bytes.set(utf8, GROUP_PAYLOAD_HEADER_LENGTH);
    return bytes;
}

/**
 * Read a decrypted group payload. Null for anything else. The caller must
 * still require the group ID and sender key to equal the frame's.
 */
export function decodeGroupPayload(bytes: Uint8Array): GroupPayload | null {
    if (bytes.length < GROUP_PAYLOAD_HEADER_LENGTH || bytes[0] !== GROUP_PAYLOAD_VERSION) return null;
    const senderKey = bytes.slice(PAYLOAD_SENDER_KEY_OFFSET, PAYLOAD_MESSAGE_ID_OFFSET);
    const revision = readUint(bytes, PAYLOAD_REVISION_OFFSET, 4);
    const sentAt = readUint(bytes, PAYLOAD_SENT_AT_OFFSET, 8);
    if (!isIdentityKey(senderKey) || !isGroupRevision(revision) || !Number.isSafeInteger(sentAt)) return null;
    let text: string;
    try {
        text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(
            bytes.subarray(GROUP_PAYLOAD_HEADER_LENGTH),
        );
    } catch {
        return null;
    }
    return {
        groupId: groupIdFromBytes(bytes.subarray(1, PAYLOAD_SENDER_KEY_OFFSET)),
        senderKey,
        messageId: groupIdFromBytes(bytes.subarray(PAYLOAD_MESSAGE_ID_OFFSET, PAYLOAD_REVISION_OFFSET)),
        revision,
        sentAt,
        text,
    };
}
