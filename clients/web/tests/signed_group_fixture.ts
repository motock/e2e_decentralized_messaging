/**
 * Builds group messages the way a member's client sends them, for tests that
 * feed the receive loop: the text inside a group payload, encrypted to the
 * group, in a group frame signed by the sending device. Uses the real core.
 */
import {
    group_encrypt,
    sign_group_frame,
    GroupHandle,
    IdentityHandle,
} from '../../../core/bindings/wasm/pkg/index.js';
import {
    decodeGroupFrame,
    encodeGroupFrame,
    encodeGroupPayload,
    groupIdToBytes,
    type GroupPayload,
} from '../src/group_wire';
import { newGroupId } from '../src/group_store';

type Identity = InstanceType<typeof IdentityHandle>;
type Group = InstanceType<typeof GroupHandle>;

/** The group ID the fixtures put in a frame unless a test names another. */
export const FIXTURE_GROUP_ID = '00112233445566778899aabbccddeeff';

/** What a group ciphertext encrypts: `text` named as written by `author` for the fixture group. */
export function groupPayloadBytes(author: Identity, text: string, change: Partial<GroupPayload> = {}): Uint8Array {
    return encodeGroupPayload({
        groupId: FIXTURE_GROUP_ID,
        senderKey: author.public_bytes(),
        messageId: newGroupId(),
        revision: 1,
        sentAt: 1_800_000_000_000,
        text,
        ...change,
    });
}

/** A group frame around `ciphertext`, signed by `sender` for `groupId`. */
export function signedGroupFrame(sender: Identity, ciphertext: Uint8Array, groupId = FIXTURE_GROUP_ID): Uint8Array {
    return encodeGroupFrame({
        groupId,
        senderKey: sender.public_bytes(),
        signature: sign_group_frame(sender, groupIdToBytes(groupId), ciphertext),
        ciphertext,
    });
}

/** A whole group message from `sender`: payload, encrypted with `group`, in a signed frame. */
export function signedGroupMessage(sender: Identity, group: Group, text: string): Uint8Array {
    return signedGroupFrame(sender, group_encrypt(group, sender, groupPayloadBytes(sender, text)));
}

/** The group ciphertext inside a group frame the app sent. Throws if the bytes are not a frame. */
export function frameCiphertext(frame: Uint8Array): Uint8Array {
    const decoded = decodeGroupFrame(frame);
    if (decoded === null) throw new Error('not a group frame');
    return decoded.ciphertext;
}
