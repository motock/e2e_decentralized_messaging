/**
 * Group control messages: how clients tell each other about a group.
 *
 * A control message is the plaintext of an ordinary 1:1 message:
 * `0x00, version, JSON`. It is an invitation, an answer to one (join, decline,
 * leave), or the creator's new member list. A message a person typed never
 * contains a zero character (see `encodeDirectText`), so the two cannot be
 * confused. A control message is only ever looked for in 1:1 mail.
 *
 * A control message names no sender. Who sent it is the device the 1:1
 * session authenticated; a sender field in the body would only be a claim.
 * That device is proven, not known: anyone holding a published key bundle can
 * send one, so a receiver must still decide whether it trusts the sender.
 *
 * Nothing here checks who may send what, a revision order or whether an
 * invitation was already answered: this module only says what the bytes are.
 * Everything decoded was written by another client. The decoder accepts
 * exactly one encoding of each message, returns null for anything else, and
 * never repairs or guesses.
 */

import { isGroupId, validatedGroupName } from './group_store';
import { isGroupRevision, isIdentityKey, isWellFormedText } from './group_wire';

const GROUP_CONTROL_MARKER = 0x00;
const GROUP_CONTROL_VERSION = 0x01;

/** The most members an invitation or a member list may name. */
export const MAX_INVITED_MEMBERS = 64;

/** The longest control message accepted, in bytes, marker and version included. */
export const MAX_GROUP_CONTROL_LENGTH = 8192;

export type GroupControl =
    | {
          type: 'invite';
          groupId: string;
          /** With the creator's key, what the group ID is derived from. */
          salt: string;
          /**
           * Random, and different for every person invited. The answers to this
           * invitation carry the same value; a receiver matches an answer on
           * group ID, invite ID and the device that sent it, never on the
           * invite ID alone.
           */
          inviteId: string;
          /** The revision of the member list below. */
          revision: number;
          name: string;
          /**
           * Recipient IDs of everyone the creator counts in the group at this
           * revision: the creator, the person this invitation is for, and
           * everyone else invited or joined.
           */
          members: string[];
      }
    /** `leave` carries the invite ID its sender joined with. */
    | { type: 'join' | 'decline' | 'leave'; groupId: string; inviteId: string }
    | {
          type: 'members';
          groupId: string;
          /** Higher than every revision the creator sent before. */
          revision: number;
          /** The whole list. Someone it no longer names is out, invited or joined. */
          members: string[];
      };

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

/** True when `value` has exactly the keys in `keys` as its own properties. */
function hasExactlyKeys(value: object, keys: string[]): boolean {
    const own = Object.getOwnPropertyNames(value);
    return own.length === keys.length && keys.every((key) => own.includes(key));
}

function isMemberList(value: unknown): value is string[] {
    if (!Array.isArray(value) || value.length === 0 || value.length > MAX_INVITED_MEMBERS) return false;
    return value.every(isRecipientId) && new Set(value).size === value.length;
}

/** True when `raw` is already a name in its stored form. */
function isStoredGroupName(raw: unknown): raw is string {
    try {
        return validatedGroupName(raw) === raw;
    } catch {
        return false;
    }
}

/**
 * The message, rebuilt with its keys in the one order they are written in, if
 * `raw` is a well-formed control message. Otherwise null.
 */
function validatedGroupControl(raw: unknown): GroupControl | null {
    if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) return null;
    const { type, groupId, salt, inviteId, revision, name, members } = raw as Record<string, unknown>;
    if (!isGroupId(groupId)) return null;

    if (type === 'join' || type === 'decline' || type === 'leave') {
        if (!hasExactlyKeys(raw, ['type', 'groupId', 'inviteId']) || !isGroupId(inviteId)) return null;
        return { type, groupId, inviteId };
    }
    if (type === 'members') {
        if (!hasExactlyKeys(raw, ['type', 'groupId', 'revision', 'members'])) return null;
        if (!isGroupRevision(revision) || !isMemberList(members)) return null;
        return { type, groupId, revision, members: [...members] };
    }
    if (type !== 'invite') return null;
    if (!hasExactlyKeys(raw, ['type', 'groupId', 'salt', 'inviteId', 'revision', 'name', 'members'])) return null;
    // The salt and the invite ID have the same shape as a group ID: 16 bytes
    // as 32 lowercase hex characters.
    if (!isGroupId(salt) || !isGroupId(inviteId)) return null;
    if (!isGroupRevision(revision) || !isStoredGroupName(name) || !isMemberList(members)) return null;
    return { type, groupId, salt, inviteId, revision, name, members: [...members] };
}

/** Encode a control message as the plaintext of a 1:1 message. */
export function encodeGroupControl(message: GroupControl): Uint8Array {
    const valid = validatedGroupControl(message);
    if (valid === null) throw new Error('invalid group control message');
    const json = new TextEncoder().encode(JSON.stringify(valid));
    const bytes = new Uint8Array(2 + json.length);
    bytes[0] = GROUP_CONTROL_MARKER;
    bytes[1] = GROUP_CONTROL_VERSION;
    bytes.set(json, 2);
    if (bytes.length > MAX_GROUP_CONTROL_LENGTH) throw new Error('invalid group control message');
    return bytes;
}

/**
 * True when a decrypted 1:1 plaintext claims to be a control message. Such a
 * plaintext is never shown as message text, whether or not it decodes.
 */
export function isGroupControl(plaintext: Uint8Array): boolean {
    return plaintext.length > 0 && plaintext[0] === GROUP_CONTROL_MARKER;
}

/**
 * Read a control message from a decrypted 1:1 plaintext. Null for anything
 * else, including a body that is not byte for byte what `encodeGroupControl`
 * writes for the same message: other key orders, repeated keys, whitespace,
 * escapes and a byte order mark are all refused, so two clients can never
 * read one message two ways.
 */
export function decodeGroupControl(plaintext: Uint8Array): GroupControl | null {
    if (!isGroupControl(plaintext) || plaintext.length > MAX_GROUP_CONTROL_LENGTH) return null;
    if (plaintext[1] !== GROUP_CONTROL_VERSION) return null;
    let json: string;
    let parsed: unknown;
    try {
        json = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(plaintext.subarray(2));
        parsed = JSON.parse(json);
    } catch {
        return null;
    }
    const valid = validatedGroupControl(parsed);
    if (valid === null || JSON.stringify(valid) !== json) return null;
    return valid;
}

/**
 * True for text a person may send as a 1:1 message. Text with a zero character
 * could read as a control message on the other side; the check covers the
 * whole text, so trimming it afterwards cannot move one to the front.
 */
export function isSendableDirectText(text: string): boolean {
    return !text.includes('\u0000');
}

/**
 * The plaintext of a 1:1 text message. The one place typed text becomes
 * message bytes, so text that would read as a control message is never sent.
 */
export function encodeDirectText(text: string): Uint8Array {
    if (!isSendableDirectText(text) || !isWellFormedText(text)) throw new Error('message text cannot be sent');
    return new TextEncoder().encode(text);
}
