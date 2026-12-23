import { useEffect, useRef, useState } from 'react';
import { group_create, group_add_member, group_remove_member, group_encrypt, group_decrypt, group_to_bytes, group_from_bytes, bundle_identity_key_bytes, IdentityHandle, GroupHandle } from '../../../core/bindings/wasm/pkg/index.js';
import { ensureWasmInit } from './wasm_init';
import { StorageGate } from './storage';
import { getStorageKey } from './storage_key';
import { getRelayWsUrl, RelayTransport } from './relay_transport';
import type { GroupConversationProps, GroupTransport } from './GroupConversation';
import type { DeviceListEntry } from './Conversation';
import type { DiscoveryTransport } from './discovery';
import { bytesToBase64 } from './base64';
import { recipientIdToPublicBytes } from './identity';
import {
    resolveGroupRecipients,
    isWellFormedIdentityKey,
    planGroupFanout,
    fanOutGroupCiphertext,
    type HeldDeviceList,
} from './group_recipients';
import { sealingKeysByAddress, sealGroupCiphertext, openSealedGroupEnvelope } from './group_sealing';
import {
    reconcileRoster,
    validatedRosterDeviceKeys,
    type TrackedRosterKey,
} from './group_roster';
import {
    validatedDeviceListVersions,
    validatedGroupBlob,
    validatedHeldDeviceLists,
    type PersistedGroupState,
} from './group_state';
import {
    addGroup,
    groupMessagesRecordId,
    groupStateRecordId,
    loadGroupIndex,
    newGroupId,
    replaceGroupId,
} from './group_store';
import { newGroupOrigin, saveGroupOrigin } from './group_origin';
import { inviteToGroup } from './group_invite_send';
import { loadPublishedMembers, publishMembers } from './group_membership';
import { withPublishedMembers } from './group_membership_apply';
import { openClosedGroupMessage, storeClosedGroupMessage } from './group_closed_inbox';
import { holdGroupMail, NOT_JOINED_NOTICE, takeHeldGroupMail } from './group_held_mail';
import { loadLeftGroup } from './group_leave';
import type { GroupControlTransport } from './group_control_send';
import { encodeGroupPayload } from './group_wire';
import { findFrameSender, openGroupFrame, readGroupPayload, signGroupFrame } from './group_message';

// The state machine and side effects behind GroupConversation.tsx: the Sender
// Keys group crypto calls (group_create/group_add_member/group_remove_member/
// group_encrypt/group_decrypt - core/bindings/wasm/src/lib.rs), StorageGate
// persistence/restore of membership AND ratchet state, the receive loop, and
// the send path. Extracted verbatim from the component so the component itself
// is presentation only; behavior, guards and user-facing strings are unchanged.
//
// Members are real peers, added by recipient ID. The hook looks up the peer's
// published prekey bundle via `lookupPrekey` (RelayTransport, same as direct
// messaging in Conversation.tsx), extracts the identity key with
// `bundle_identity_key_bytes`, and passes that real looked-up public key to
// `group_add_member`. There is no demo/local-identity member path: every chip
// in the member list is a relay-reachable peer.
//
// Group membership (the member list with recipient IDs and public keys) is
// persisted via the existing StorageGate pattern (encrypted IndexedDB), so it
// survives a page reload — matching how identity persistence already works in
// identity.ts.
//
// The group's *sender-key ratchet state* is persisted too, via the real
// serialize/restore bindings (group_to_bytes / group_from_bytes,
// core/bindings/wasm/src/lib.rs). The persisted blob is what lets a reload
// resume the running session instead of starting a new one. Starting a new one
// is not itself a key-reuse hazard: GroupSession::new seeds the chain key from
// a fresh CSPRNG (core/protocol/src/group.rs), not from the sender's public
// key, so a rebuilt session cannot re-derive a (key, nonce) pair the old one
// already used. The reuse hazard is resuming a *stale* blob: a restored chain
// that lags the last ciphertext emitted would encrypt from a position already
// used. The save therefore happens before each send, and a failed save aborts
// the send. The serialized blob is secret ratchet state (the chain key,
// verbatim), so it is stored ONLY through the encrypted StorageGate, never
// plaintext, and never logged. On reload the hook restores the session with
// group_from_bytes; only a record that predates ratchet persistence (no blob)
// falls back to replaying group_create + group_add_member, and a record whose
// blob is present but corrupt fails closed (no group is restored).

export interface GroupMessageResult {
    ok: boolean;
    error?: string;
}

export interface GroupMessage {
    id: string;
    plaintext: string;
    timestamp: number;
    // Retained-but-unpopulated legacy slot: nothing writes a real value any
    // more. The demo-member decrypt loop that was its only producer was
    // removed, and it cannot be repopulated for real peers - the app holds
    // only their public bundles, so it cannot decrypt as a member. It is kept
    // (rather than deleted) because it is part of the persisted GroupMessage
    // shape, so dropping the key would silently change a stored schema; both
    // writers now set `{}`.
    decryptResults: Record<string, GroupMessageResult>;
    // True for messages sent by the local user; false for received messages
    // decrypted from the relay. Omitted/undefined for backward compat with
    // persisted messages from before this field existed.
    sentByMe?: boolean;
    // ── GRP-7: sender attribution for received messages ─────────────────
    // Stable identity of the sender of a RECEIVED message: the hex-encoded
    // public identity key of the group member whose device signed it. Undefined
    // for messages sent by the local user, and for messages stored before
    // group messages were signed.
    senderId?: string;
    // The ID its author gave a RECEIVED message, under the encryption. With
    // `senderId` it is how a message delivered twice is recognised.
    messageId?: string;
    // Short, stable, human-readable label derived from `senderId` (the first
    // four bytes of the sender's public key, hex-encoded) — what the UI shows.
    senderLabel?: string;
    // Stable fingerprint of the group membership this message belongs to, so
    // messages can be grouped instead of collapsing into one flat log.
    groupId?: string;
    // ── GRP-7: send outcome ─────────────────────────────────────────────
    // How the per-DEVICE fan-out actually went. A group envelope carries one
    // ciphertext that is delivered to every recipient device mailbox — the bare
    // handle for device 0, `${handle}:${deviceId}` for each linked device,
    // including the sender's own other devices. `sent` when every device of
    // every real member resolved; `partial` when some did and some did not (a
    // member with two devices and one failure is partial); `failed` when none
    // did. The sender's own devices are delivered to but are not members, so
    // they never affect the status or the counts. Undefined for received
    // messages.
    sendStatus?: 'sent' | 'partial' | 'failed';
    // Real members with at least one failed device, and real members addressed
    // (never devices, and never the sender's own handle).
    sendFailures?: number;
    sendTotal?: number;
    sendError?: string;
}

/**
 * A real peer added by recipient ID. There is no local private key — only the
 * public identity key looked up from the relay. The `recipientId` is the
 * address the user typed; `publicBytes` is the identity key extracted from the
 * looked-up prekey bundle via `bundle_identity_key_bytes`.
 */
interface RealMember {
    recipientId: string;
    publicBytes: Uint8Array;
}

/**
 * The wire format's cap on wrapper recipients in one group envelope.
 *
 * `GroupSession::encrypt_as` seals the per-message key to every identity key in
 * the roster, and the envelope carries one wrapper per recipient. Past this the
 * envelope cannot be encoded, so a send that would exceed it is refused with a
 * clear error instead of producing an undeliverable message.
 */
const MAX_GROUP_RECIPIENTS = 255;

/**
 * The discovery transport used when the caller injected none.
 *
 * It serves no lists, so every member resolves to its bare handle — the
 * resolver's documented fallback, and the pre-GF-2 addressing. It exists so
 * reconciliation can run unconditionally: the recipient-limit check and the
 * roster/floor persistence must not depend on a transport being supplied.
 */
const NO_DISCOVERY: DiscoveryTransport = {
    publishDiscovery: async () => {},
    lookupDiscovery: async () => null,
};

const GROUP_STORE = 'session' as const;
const GROUP_MESSAGES_STORE = 'messages' as const;
/** The name a group gets until the user can choose one. */
const DEFAULT_GROUP_NAME = 'Group';

/** Byte-wise equality for two public identity keys. */
function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
    if (a.length !== b.length) return false;
    for (let i = 0; i < a.length; i++) {
        if (a[i] !== b[i]) return false;
    }
    return true;
}

/** Lowercase hex of a byte string. */
function toHex(bytes: Uint8Array): string {
    return Array.from(bytes)
        .map((b) => b.toString(16).padStart(2, '0'))
        .join('');
}

/** The short, stable sender label the UI renders (first 4 key bytes, hex). */
function shortSenderLabel(publicBytes: Uint8Array): string {
    return toHex(publicBytes.slice(0, 4));
}

/** A stable fingerprint of a group's membership, so messages can be grouped. */
function groupFingerprint(members: Array<{ recipientId: string }>): string {
    const joined = members
        .map((m) => m.recipientId)
        .sort()
        .join('|');
    let hash = 0x811c9dc5;
    for (let i = 0; i < joined.length; i++) {
        hash ^= joined.charCodeAt(i);
        hash = Math.imul(hash, 0x01000193) >>> 0;
    }
    return hash.toString(16).padStart(8, '0');
}

/**
 * Parse the wrapper roster out of a Sender Keys group ciphertext.
 *
 * Wire format (core/protocol/src/group.rs, `encrypt_as`):
 *
 *   nonce(12) | payload_len(u32 LE) | AES-GCM payload | wrapper_count(u8)
 *     | (member_pubkey(33) | sealed_len(u16 LE) | sealed)*
 *
 * Returns the public keys of the members the sender addressed, or `null` when
 * the bytes are not a structurally valid group ciphertext. `null` is a
 * fail-closed signal: the caller must neither attribute nor decrypt it.
 */
function parseWrapperRoster(envelope: Uint8Array): Uint8Array[] | null {
    if (envelope.length < 12 + 4 + 1) return null;
    const view = new DataView(envelope.buffer as ArrayBuffer, envelope.byteOffset, envelope.byteLength);
    const payloadLen = view.getUint32(12, true);
    let pos = 16 + payloadLen;
    if (pos + 1 > envelope.length) return null;
    const count = envelope[pos];
    pos += 1;
    const roster: Uint8Array[] = [];
    for (let i = 0; i < count; i++) {
        if (pos + 33 + 2 > envelope.length) return null;
        roster.push(envelope.slice(pos, pos + 33));
        pos += 33;
        const sealedLen = view.getUint16(pos, true);
        pos += 2;
        if (pos + sealedLen > envelope.length) return null;
        pos += sealedLen;
    }
    return roster;
}

/**
 * The state machine and side effects behind `GroupConversation`. Returns the
 * state the component renders plus the handlers its controls call.
 */
/**
 * The mailbox this device polls for inbound group envelopes (GF-4).
 *
 * A group message is addressed per *device*, not per account, so the receive
 * loop must poll this device's own mailbox rather than the account's bare
 * handle. The rule is the same one the direct Conversation loop uses (MD-17b):
 * the primary device (id 0) is addressed by the bare account handle, while a
 * linked device (id >= 1) is addressed as `${accountHandle}:${deviceId}`.
 *
 * Fails safe: with no account handle, or a device id that is absent/null/
 * negative, the caller's `selfRecipientId` is polled exactly as before GF-4.
 */
export function groupReceiveAddress({
    accountHandle,
    deviceId,
    selfRecipientId,
}: {
    accountHandle?: string;
    deviceId?: number;
    selfRecipientId?: string;
}): string | undefined {
    if (accountHandle && typeof deviceId === 'number' && deviceId >= 1) {
        return `${accountHandle}:${deviceId}`;
    }
    return selfRecipientId;
}

/**
 * The arguments `useGroupConversation` accepts.
 *
 * The first four are the component's own props. `ownDevices` and `discovery`
 * are GF-2 additions and are deliberately *optional*: the component does not
 * pass them yet (wiring them through `GroupConversation.tsx` is out of this
 * story's scope), and with neither supplied the send path keeps its pre-GF-2
 * behaviour of addressing the roster as-is.
 */
export interface UseGroupConversationArgs
    extends Pick<GroupConversationProps, 'transport' | 'sendTransport' | 'storageGate' | 'identity' | 'selfRecipientId'> {
    /**
     * The sender's own devices, as published in its own signed device list.
     *
     * Used to fan a group message out to the sender's *other* devices so they
     * can decrypt it too. Defaults to empty: with no list the sender simply
     * does not address itself.
     */
    ownDevices?: DeviceListEntry[];
    /**
     * Transport for signed device-list discovery (MD-9).
     *
     * `RelayTransport` satisfies it. When omitted, the resolver cannot look up
     * any member's device list, so every member falls back to its bare handle
     * and the send addresses the roster exactly as it did before GF-2.
     */
    discovery?: DiscoveryTransport;
    /**
     * Called once the store holds a group this hook listed itself (creating a
     * group when none was open), so a list of groups shown beside this view
     * can read the store again.
     */
    onGroupListed?: () => void;
    /**
     * A connection whose envelopes are delivered as direct messages, for the
     * invitation sent to each person the group's creator adds. Without it no
     * invitation is sent.
     */
    controlTransport?: GroupControlTransport;
    /** Change this value when a member list from a group's creator has been stored. */
    membershipRefreshToken?: number;
    /**
     * The sender's own account handle (the discovery key its signed device list
     * is published under). Defaults to `selfRecipientId`, which is the account
     * handle this app uses (`App.tsx` passes `identity.recipientId` as the
     * account handle when publishing its own list).
     */
    ownAccountHandle?: string;
    /**
     * The device id this client is running as. Defaults to 0 (the primary),
     * which is the only device that can exist before device linking.
     */
    currentDeviceId?: number;
    /**
     * The account handle this device's mailbox is published under (GF-4).
     *
     * Together with `deviceId` this selects the *receive* address: the primary
     * polls the bare handle, a linked device polls `${accountHandle}:${deviceId}`
     * (see `groupReceiveAddress`). Distinct from `ownAccountHandle`, which the
     * send path uses to fan a message out to the sender's other devices.
     * Defaults to `selfRecipientId`, i.e. today's behaviour.
     */
    accountHandle?: string;
    /**
     * The device id this client is running as, for the receive address (GF-4).
     * 0 is the primary (bare handle); >= 1 is a linked device. Absent or null
     * falls back to `selfRecipientId` — fail safe, never a crash.
     */
    deviceId?: number;
}

export function useGroupConversation({
    transport,
    sendTransport,
    storageGate,
    identity: identityProp,
    selfRecipientId,
    ownDevices,
    discovery,
    ownAccountHandle,
    currentDeviceId,
    accountHandle,
    deviceId,
    onGroupListed,
    controlTransport,
    membershipRefreshToken = 0,
}: UseGroupConversationArgs) {
    const onGroupListedRef = useRef(onGroupListed);
    onGroupListedRef.current = onGroupListed;
    const controlTransportRef = useRef(controlTransport);
    controlTransportRef.current = controlTransport;
    const [ready, setReady] = useState(false);
    const [error, setError] = useState<string | null>(null);
    const [selfIdentity, setSelfIdentity] = useState<InstanceType<typeof IdentityHandle> | null>(null);
    const [group, setGroup] = useState<InstanceType<typeof GroupHandle> | null>(null);
    const [realMembers, setRealMembers] = useState<RealMember[]>([]);
    // Real peers that were removed from the group but kept visible so the
    // user can re-add them.
    const [removedRealMembers, setRemovedRealMembers] = useState<RealMember[]>([]);
    const [messages, setMessages] = useState<GroupMessage[]>([]);
    const [input, setInput] = useState('');
    const [peerIdInput, setPeerIdInput] = useState('');
    const [addingPeer, setAddingPeer] = useState(false);
    // Counts invitations tried, so the view can read their stored status again.
    const [inviteAttempts, setInviteAttempts] = useState(0);
    const [peerError, setPeerError] = useState<string | null>(null);
    const [decryptionWarning, setDecryptionWarning] = useState<string>('');
    // GRP-7: the outcome of the most recent group send, surfaced in the UI the
    // way Conversation.tsx surfaces a direct-send failure (its `status` line).
    // Per-message outcomes live on the message itself, so a later successful
    // send never hides an earlier failure.
    const [sendError, setSendError] = useState<string | null>(null);
    // GF-2: the durable monotonic floor for member device lists — the highest
    // version applied per account handle. Kept in a ref (not state) because it
    // is read and written inside the send path, never rendered, and must not
    // trigger a re-render mid-send. Persisted alongside the group state so a
    // reload cannot reset it to empty and let a replayed list through.
    const deviceListVersionsRef = useRef<Map<string, number>>(new Map());
    // GF-2: every device identity key this client added to the group roster,
    // keyed by hex so the set stays de-duplicated, together with the account it
    // belongs to so `removePeer` can purge that member's keys immediately. The
    // roster itself cannot be enumerated, so this tracked set is the only way
    // to evict a key that stops being a recipient (a removed member's linked
    // device, or a revoked device). Persisted alongside the group state; a
    // reload without it would leave those keys in the restored roster.
    const rosterDeviceKeysRef = useRef<Map<string, TrackedRosterKey>>(new Map());
    // GF-2: the last verified device list contents per handle, persisted beside
    // the version floor. The floor makes an unchanged list "not newer", so
    // without the contents every send after the first would resolve the member
    // to its bare primary and the sweep would evict its linked devices.
    const heldDeviceListsRef = useRef<Map<string, HeldDeviceList>>(new Map());

    // GRP-6: when no transport is injected (the App-level wiring was scoped out
    // of this story), build the default transport tagged with THIS loop's
    // envelope kind so outgoing envelopes carry the out-of-band "group" tag and
    // the two receive loops stop consuming each other's mail. An injected
    // transport is used as-is (tests inject kindless mocks; a missing kind then
    // falls through to this loop's decrypt, which is the fail-closed policy).
    const transportRef = useRef<GroupTransport>(
        transport ?? new RelayTransport(getRelayWsUrl(), 'group'),
    );
    // Send and prekey lookup need no mailbox ownership, so they go out on a
    // transport that never authenticates. When the caller injects only one
    // transport it carries both roles.
    const sendTransportRef = useRef<Pick<GroupTransport, 'lookupPrekey' | 'sendEnvelope'>>(
        sendTransport ?? transportRef.current,
    );

    // RelayTransport allows only ONE request in flight (see its one-in-flight
    // constraint): a second concurrent op overwrites the single pending slot and
    // the first caller's promise never settles. The receive loop polls
    // pickupEnvelope on an interval while the send path fires sendEnvelope
    // without awaiting, so a send landing mid-poll would hang that poll forever
    // — pollInFlightRef would stay true and the receive loop would be dead for
    // the rest of the session. Funnel every transport op through this chain so
    // ops are serialized instead of overlapping.
    const transportQueueRef = useRef<Promise<unknown>>(Promise.resolve());
    const runTransportOp = <T,>(op: () => Promise<T>): Promise<T> => {
        const next = transportQueueRef.current.then(op, op);
        transportQueueRef.current = next.then(
            () => undefined,
            () => undefined,
        );
        return next;
    };
    const gateRef = useRef<StorageGate | undefined>(storageGate);
    // The ID of the open group: its records are stored under this ID (see
    // group_store.ts). Null until a group is loaded or created.
    const activeGroupIdRef = useRef<string | null>(null);
    // The ID group frames carry while there is no open stored group.
    const unstoredGroupIdRef = useRef<string | null>(null);
    // Settles once the open group is listed in the stored index. Writes of the
    // group's own records wait for it, so a record is never stored for a group
    // the index does not list.
    const groupListedRef = useRef<Promise<void>>(Promise.resolve());
    // Track whether we've attempted to load persisted state so we don't
    // overwrite it with an empty group on the first render.
    const loadedRef = useRef(false);
    // Track whether persisted messages have been loaded (separate from group
    // state loading because messages have their own store/record).
    const messagesLoadedRef = useRef(false);
    // Dedup set for picked-up envelopes (base64 of envelope bytes) — prevents
    // the relay returning the same envelope on consecutive polls from creating
    // duplicate messages. Mirrors Conversation.tsx's receive-loop dedup.
    const seenEnvelopesRef = useRef<Set<string>>(new Set());
    // In-flight guard: prevents overlapping polls when I/O is slow. Mirrors
    // Conversation.tsx's pollInFlightRef pattern.
    const pollInFlightRef = useRef(false);
    // Mirror group/selfIdentity state into refs so the receive-loop effect
    // (which depends on [identityProp, selfRecipientId], not [group]) always
    // reads the latest values without re-subscribing the interval on every
    // group change.
    const groupRef = useRef<InstanceType<typeof GroupHandle> | null>(null);
    const selfIdentityRef = useRef<InstanceType<typeof IdentityHandle> | null>(null);
    useEffect(() => { groupRef.current = group; }, [group]);
    useEffect(() => { selfIdentityRef.current = selfIdentity; }, [selfIdentity]);
    // GRP-7: the real (on-the-wire) members, mirrored into a ref so the
    // receive-loop effect can attribute a picked-up envelope without
    // re-subscribing the poll interval on every membership change. Every
    // member is a relay-addressed peer, so all of them are attribution
    // candidates.
    const knownMembersRef = useRef<RealMember[]>([]);
    useEffect(() => { knownMembersRef.current = realMembers; }, [realMembers]);

    // Keep the prop-derived refs fresh WITHOUT re-running the one-time init.
    // The init effect below rebuilds the GroupHandle and re-reads persisted
    // state, so it must only re-run when the identity itself changes — not on a
    // relay-URL change, which would silently rebuild the group and drop
    // in-memory ratchet state. Declared before the init effect so it runs first
    // on the render that supplies real props.
    useEffect(() => {
        if (transport) transportRef.current = transport;
        const nextSendTransport = sendTransport ?? transport;
        if (nextSendTransport) sendTransportRef.current = nextSendTransport;
        if (storageGate) gateRef.current = storageGate;
    }, [transport, sendTransport, storageGate]);

    // GF-2: the sender's own devices and the discovery transport are read by
    // the send path only, so they live in refs kept fresh per render rather
    // than in the init effect's dependency list (which must stay identity-only).
    const ownDevicesRef = useRef<DeviceListEntry[]>(ownDevices ?? []);
    const discoveryRef = useRef<DiscoveryTransport | undefined>(discovery);
    const ownAccountHandleRef = useRef<string | undefined>(ownAccountHandle);
    const currentDeviceIdRef = useRef<number>(currentDeviceId ?? 0);
    useEffect(() => {
        ownDevicesRef.current = ownDevices ?? [];
        discoveryRef.current = discovery;
        ownAccountHandleRef.current = ownAccountHandle;
        currentDeviceIdRef.current = currentDeviceId ?? 0;
    }, [ownDevices, discovery, ownAccountHandle, currentDeviceId]);

    useEffect(() => {
        let cancelled = false;
        // Criterion 3 — fail closed. With no identity/selfRecipientId the group
        // view must not silently pretend to be connected: no throwaway
        // identity, no receive loop, and crucially no persisted-config ref
        // (gateRef) written from a permissive default. Leaving gateRef untouched
        // is what keeps a LATER render that does supply real props correct.
        if (!identityProp || !selfRecipientId) {
            // The render path already prefixes this with "Group conversation
            // unavailable: ", so keep the message itself free of a second
            // "unavailable" clause.
            setError('no identity supplied.');
            setReady(false);
            return;
        }
        setError(null);
        ensureWasmInit()
            .then(async () => {
                if (cancelled) return;
                const self = identityProp;
                setSelfIdentity(self);

                // Load persisted group state (if any) so membership survives
                // a page reload. The GroupHandle is not serializable, so we
                // reconstruct it from the persisted member list.
                if (!gateRef.current) {
                    gateRef.current = new StorageGate({
                        indexedDB: (globalThis as any).indexedDB,
                        keyBytes: getStorageKey(),
                    });
                }
                const gate = gateRef.current;
                let storeOpen = true;
                try {
                    await gate.open();
                } catch (e) {
                    // The store could not be opened (e.g. IndexedDB is
                    // unavailable). There is no store to read from or write to,
                    // so drop the unusable gate: the persist path then treats
                    // this as "no store" and does not block a send on a write
                    // that could never succeed.
                    console.error('Failed to open group state store', e);
                    storeOpen = false;
                    gateRef.current = undefined;
                }
                try {
                    // Which group is open. An index that cannot be read leaves
                    // no open group, so nothing below reads or overwrites a
                    // record that may belong to one.
                    activeGroupIdRef.current = storeOpen
                        ? (await loadGroupIndex(gate)).activeId
                        : null;
                } catch (e) {
                    console.error('Failed to load the group list', e);
                    activeGroupIdRef.current = null;
                }
                const activeGroupId = activeGroupIdRef.current;
                try {
                    const persisted = storeOpen && activeGroupId
                        ? ((await gate.get(GROUP_STORE, groupStateRecordId(activeGroupId))) as
                              | PersistedGroupState
                              | null)
                        : null;
                    // GF-2: restore the device-list version floor. Merged with
                    // `Math.max` so a restored record can never *lower* a floor
                    // already held in memory (an unreadable or stale record must
                    // not re-open the replay window).
                    const restoredVersions = validatedDeviceListVersions(
                        persisted?.deviceListVersions,
                    );
                    for (const [handle, version] of restoredVersions) {
                        const held = deviceListVersionsRef.current.get(handle);
                        if (held === undefined || version > held) {
                            deviceListVersionsRef.current.set(handle, version);
                        }
                    }
                    // GF-2: restore the tracked roster keys so a device removed
                    // before the reload can still be evicted from the restored
                    // blob. Merged rather than replaced: a key already tracked
                    // in this session is identical, and dropping it would lose
                    // the eviction record for the roster the blob carries.
                    for (const tracked of validatedRosterDeviceKeys(
                        persisted?.rosterDeviceKeys,
                    )) {
                        const hex = toHex(tracked.identityKey);
                        if (!rosterDeviceKeysRef.current.has(hex)) {
                            rosterDeviceKeysRef.current.set(hex, tracked);
                        }
                    }
                    // GF-2: restore the cached device lists. Merged by version
                    // so an older record can never replace a newer list already
                    // held in memory.
                    for (const [handle, list] of validatedHeldDeviceLists(
                        persisted?.deviceLists,
                    )) {
                        const held = heldDeviceListsRef.current.get(handle);
                        if (held === undefined || list.version > held.version) {
                            heldDeviceListsRef.current.set(handle, list);
                        }
                    }
                    if (persisted?.members?.length) {
                        const restored: RealMember[] = persisted.members.map((m) => ({
                            recipientId: m.recipientId,
                            publicBytes: new Uint8Array(m.publicBytes),
                        }));
                        // Restore the ratchet state from the persisted blob when
                        // the record has one. group_from_bytes fails closed on
                        // empty/truncated/corrupt input, and we must NOT fall back
                        // to building a fresh session then: a fresh session starts
                        // a different chain, and silently dropping the persisted
                        // state is the very failure this persistence prevents.
                        let restoredGroup: GroupHandle | null = null;
                        let blobError: unknown = null;
                        try {
                            const blob = validatedGroupBlob(persisted.blob);
                            if (blob) {
                                restoredGroup = group_from_bytes(blob);
                            }
                        } catch (e) {
                            blobError = e;
                            restoredGroup = null;
                        }
                        if (restoredGroup) {
                            // Real restore: the session continues from the
                            // persisted chain-key position.
                            setGroup(restoredGroup);
                            setRealMembers(restored);
                        } else if (blobError) {
                            // Fail closed: corrupt/truncated blob. Surface the
                            // failure and leave the group unset so nothing can
                            // send under a rewound chain.
                            console.error('Failed to restore persisted group ratchet state', blobError);
                            if (!cancelled) {
                                setError(
                                    'Stored group state is corrupt; the group session was not restored. ' +
                                    'Clear this site\'s stored data to start a new group.',
                                );
                            }
                        } else {
                            // Legacy record (no blob — written before ratchet
                            // persistence): replay the old reconstruction path.
                            // This only happens for records that never carried
                            // ratchet state, so there is nothing to resume.
                            let replayed = group_create(self);
                            for (const m of persisted.members) {
                                replayed = group_add_member(replayed, new Uint8Array(m.publicBytes));
                            }
                            setGroup(replayed);
                            setRealMembers(restored);
                        }
                    }
                } catch (e) {
                    console.error('Failed to load persisted group state', e);
                }

                // Load persisted group messages (if any) so history survives
                // a page reload — matching Conversation.tsx's message persistence.
                try {
                    const persistedMsgs = storeOpen && activeGroupId
                        ? ((await gate.get(GROUP_MESSAGES_STORE, groupMessagesRecordId(activeGroupId))) as
                              | GroupMessage[]
                              | null)
                        : null;
                    if (persistedMsgs && persistedMsgs.length) {
                        setMessages(persistedMsgs);
                    }
                } catch (e) {
                    console.error('Failed to load persisted group messages', e);
                }
                messagesLoadedRef.current = true;

                loadedRef.current = true;
                setReady(true);
            })
            .catch((e: unknown) => {
                console.error('Failed to initialize group session', e);
                if (!cancelled) setError(e instanceof Error ? e.message : String(e));
            });
        return () => {
            cancelled = true;
        };
    }, [identityProp, selfRecipientId]);

    // Persist the current real-member list AND the group's sender-key ratchet
    // state to StorageGate so both survive a page reload. Called after every
    // membership change and after every send (the ratchet advances on each
    // sent message, so the blob must be re-serialized then too).
    //
    // The blob is secret ratchet state: it goes through the encrypted
    // StorageGate only, and is never logged. A serialization failure is
    // logged without the blob and leaves the previously persisted state
    // untouched.
    const persistGroupState = async (
        members: RealMember[],
        groupHandle?: GroupHandle | null,
    ): Promise<boolean> => {
        const gate = gateRef.current;
        // No store to write to (or the initial load has not finished yet):
        // there is nothing to persist and nothing was lost, so this is not a
        // failure and must not block a send.
        if (!gate || !loadedRef.current) return true;
        // No open group means no record to write to. With a group handle in
        // hand that is a failure, not a no-op: its state would be lost.
        const activeGroupId = activeGroupIdRef.current;
        const handle = groupHandle !== undefined ? groupHandle : groupRef.current;
        if (!activeGroupId) return !handle;
        try {
            const state: PersistedGroupState = {
                members: members.map((m) => ({
                    recipientId: m.recipientId,
                    publicBytes: Array.from(m.publicBytes),
                })),
            };
            if (handle) {
                state.blob = Array.from(group_to_bytes(handle));
            }
            // GF-2: carry the device-list version floor forward. Without this
            // the floor would reset to empty on reload and a replayed older
            // (validly signed) list could resurrect a revoked device.
            if (deviceListVersionsRef.current.size > 0) {
                state.deviceListVersions = Array.from(deviceListVersionsRef.current.entries());
            }
            // GF-2: carry the tracked roster keys forward. Without them a
            // reload cannot tell which roster entries were added for a device
            // that is later removed, and the eviction never happens.
            if (rosterDeviceKeysRef.current.size > 0) {
                state.rosterDeviceKeys = Array.from(rosterDeviceKeysRef.current.values()).map(
                    (tracked) => [tracked.accountHandle, Array.from(tracked.identityKey)],
                );
            }
            // GF-2: cache the verified list contents too. The floor alone makes
            // an unchanged list resolve to the bare primary on the next send.
            if (heldDeviceListsRef.current.size > 0) {
                state.deviceLists = Array.from(heldDeviceListsRef.current.entries()).map(
                    ([handle, list]) => [
                        handle,
                        {
                            version: list.version,
                            devices: list.devices.map((device) => [
                                device.deviceId,
                                Array.from(device.identityKey),
                            ]),
                        },
                    ],
                );
            }
            await groupListedRef.current;
            await gate.put(GROUP_STORE, groupStateRecordId(activeGroupId), state);
            return true;
        } catch (e) {
            console.error('Failed to persist group state', e);
            return false;
        }
    };

    // Persist group messages whenever they change — matching Conversation.tsx's
    // message persistence pattern. Skipped until the initial load completes so
    // we don't overwrite persisted history with an empty array on mount.
    useEffect(() => {
        if (!messagesLoadedRef.current) return;
        const gate = gateRef.current;
        const activeGroupId = activeGroupIdRef.current;
        if (!gate || !activeGroupId) return;
        gate.open()
            .then(() => groupListedRef.current)
            .then(() => gate.put(GROUP_MESSAGES_STORE, groupMessagesRecordId(activeGroupId), messages))
            .catch((e) => console.error('Failed to persist group messages', e));
    }, [messages]);

    // ── Receive loop ───────────────────────────────────────────────────────
    // Poll the relay for inbound group envelopes addressed to the local user
    // (by their own recipient ID) on a fixed interval while the component is
    // mounted. On a successful pickup, decrypt with group_decrypt and append
    // the plaintext to the message history. NotFound/Expired (empty mailbox)
    // are normal, not errors. A decrypt failure (tampered ciphertext, AEAD
    // auth failure) fails closed: no plaintext is rendered and a visible
    // role='alert' warning is surfaced — mirroring Conversation.tsx's
    // receive-loop fail-closed pattern.
    useEffect(() => {
        if (!identityProp || !selfRecipientId) return;

        // GF-4: poll *this device's* mailbox, not the account's bare handle.
        const receiveAddress = groupReceiveAddress({ accountHandle, deviceId, selfRecipientId });

        let cancelled = false;
        let timer: ReturnType<typeof setInterval> | null = null;
        const POLL_INTERVAL_MS = 5000;
        let heldMailBudget = 64;

        async function pollOnce() {
            if (cancelled) return;
            if (pollInFlightRef.current) return; // skip overlapping poll
            pollInFlightRef.current = true;
            let isFromHeldMail = false;
            try {
                await ensureWasmInit();

                // Check for the group handle BEFORE picking up. If the group
                // hasn't been created yet (or is being restored from persisted
                // state), we must not pick up envelopes — the relay's store-and-
                // forward mailbox is destructive (pickup removes the envelope),
                // so consuming an envelope we can't yet decrypt would lose it.
                const currentGroup = groupRef.current;
                const currentSelf = selfIdentityRef.current;
                if (!currentGroup || !currentSelf) return;

                // Mail kept from before this client joined its group is read
                // first, exactly as if the relay had just delivered it.
                const heldGate = gateRef.current;
                const held = heldGate ? await takeHeldGroupMail(heldGate).catch(() => null) : null;
                isFromHeldMail = held !== null;
                const picked =
                    held ??
                    (await runTransportOp(() => transportRef.current.pickupEnvelope(receiveAddress!)));

                // ── Envelope-kind routing (GRP-6, out-of-band) ──────────────
                // The kind travels as a sibling field of the relay's
                // pickup_envelope op — never inside the ciphertext. Normalize
                // both pickup shapes: a bare Uint8Array (legacy mocks / no tag)
                // or a `{ envelope, kind }` result.
                const envelope: Uint8Array =
                    picked instanceof Uint8Array ? picked : picked.envelope;
                const envelopeKind: string | undefined = (picked as any).kind;
                // This is the GROUP loop. The transport already sent
                // `kind: 'group'` on the pickup op, so the relay keeps
                // direct-kind envelopes queued for the direct loop and this
                // branch should not fire against a filtering relay. It is kept
                // as a DEFENSIVE FALLBACK for a non-filtering peer (legacy
                // relay / mock): a known foreign kind ("direct") must not be
                // decrypted here, so we skip it without surfacing the tampered
                // warning. A missing or UNKNOWN kind FALLS THROUGH to this
                // loop's decrypt (fail closed = not silently misrouted, not
                // skipped).
                if (envelopeKind === 'direct') {
                    return; // foreign kind: leave for the owning loop
                }

                // Dedup: the relay may return the same envelope on consecutive polls.
                const envelopeKey = bytesToBase64(envelope);
                if (seenEnvelopesRef.current.has(envelopeKey)) return;
                seenEnvelopesRef.current.add(envelopeKey);

                // The relay only ever holds the sealed form. Open it before
                // anything reads the roster; an envelope that does not open
                // (unsealed, sealed to another device, or tampered) is discarded.
                const inner = openSealedGroupEnvelope(currentSelf, envelope);
                if (inner === null) {
                    console.warn('group envelope could not be opened; discarded');
                    setDecryptionWarning(
                        'A received group message could not be verified and was discarded. ' +
                        'This may indicate a tampered or corrupted message.',
                    );
                    return;
                }

                // What the seal held must be a group frame signed by the device
                // it names. Anything else, which includes group mail from a
                // build that did not sign it, is discarded unread.
                const frame = openGroupFrame(inner);
                if (frame === null) {
                    console.warn('group envelope is not a signed group message; discarded');
                    setDecryptionWarning(
                        'A received group message could not be verified and was discarded. ' +
                        'This may indicate a tampered or corrupted message.',
                    );
                    return;
                }

                // Mail for another group this client holds is checked against
                // that group and kept with its messages. It says nothing about
                // the open group, so it raises no warning here either way.
                const closedGate = gateRef.current;
                if (closedGate && frame.groupId !== (activeGroupIdRef.current ?? unstoredGroupIdRef.current)) {
                    const closed = await openClosedGroupMessage(closedGate, frame, currentGroup, currentSelf);
                    if (closed === null) {
                        console.warn('group message for a group that is not open could not be verified; discarded');
                        return;
                    }
                    if (closed !== 'not-held') {
                        await storeClosedGroupMessage<GroupMessage>(closedGate, frame.groupId, {
                            id: Math.random().toString(36).slice(2),
                            plaintext: closed.payload.text,
                            timestamp: Date.now(),
                            decryptResults: {},
                            sentByMe: false,
                            senderId: toHex(closed.sender.publicBytes),
                            senderLabel: shortSenderLabel(closed.sender.publicBytes),
                            messageId: closed.payload.messageId,
                            groupId: groupFingerprint(closed.members),
                        });
                        return;
                    }
                    // Mail for a group this client is invited to waits, unread,
                    // for the answer. It may be delivered again after that.
                    const kept = await holdGroupMail(closedGate, frame.groupId, envelope);
                    if (kept === 'held') {
                        seenEnvelopesRef.current.delete(envelopeKey);
                    } else if (kept === 'full') {
                        console.warn('group message for a group not joined yet; too many are waiting, discarded');
                    } else {
                        // Not this client's to read. It says nothing about the
                        // open group, so it is not called tampering.
                        console.warn('group message for a group this client has not joined; discarded');
                        setDecryptionWarning(NOT_JOINED_NOTICE);
                    }
                    return;
                }

                // What is sent to a group this client left is not read.
                const openGroupId = activeGroupIdRef.current;
                if (closedGate && openGroupId && (await loadLeftGroup(closedGate, openGroupId)) !== null) return;

                // Decrypt — fail closed. A tampered/corrupted envelope throws
                // here; we surface a warning and never render any plaintext.

                // GRP-7: parse the wrapper roster BEFORE decrypting. The roster
                // is the list of members the sender addressed, so if the local
                // user's own key is not in it this envelope was not addressed to
                // us (a non-member's envelope, or a malformed one) — reject it
                // without producing any plaintext.
                const roster = parseWrapperRoster(frame.ciphertext);
                const selfPublicBytes = currentSelf.public_bytes();
                if (!roster || !roster.some((key) => bytesEqual(key, selfPublicBytes))) {
                    console.warn('group envelope is not addressed to this member; discarded');
                    setDecryptionWarning(
                        'A received group message was not addressed to this member and was discarded.',
                    );
                    return;
                }
                // The signature proves which device sent the frame. That device
                // must be a member's: its primary device, or one on the member's
                // verified device list.
                const sender = findFrameSender(
                    frame.senderKey,
                    knownMembersRef.current,
                    heldDeviceListsRef.current,
                );
                if (sender === null) {
                    console.warn('group message is not from a member of this group; discarded');
                    setDecryptionWarning(
                        'A received group message was not from a member of this group and was discarded.',
                    );
                    return;
                }

                let plaintext: Uint8Array;
                try {
                    plaintext = group_decrypt(currentGroup, currentSelf, frame.ciphertext);
                } catch (e) {
                    const msg = e instanceof Error ? e.message : String(e);
                    console.warn('group_decrypt failed for picked-up envelope', { error: msg });
                    setDecryptionWarning(
                        'A received group message could not be verified and was discarded. ' +
                        'This may indicate a tampered or corrupted message.',
                    );
                    return;
                }

                // A member can sign another member's ciphertext as its own, so
                // the signature does not say who wrote the text. The author
                // names itself and the group under the encryption; both must
                // equal the frame's.
                const payload = readGroupPayload(frame, plaintext);
                if (payload === null) {
                    console.warn('group message does not name its sender and group; discarded');
                    setDecryptionWarning(
                        'A received group message could not be verified and was discarded. ' +
                        'This may indicate a tampered or corrupted message.',
                    );
                    return;
                }
                // A message is for the group it names. One a member wrote for
                // another group they are also in is not shown in this one. It
                // is not a sign of tampering, so it raises no warning.
                if (payload.groupId !== (activeGroupIdRef.current ?? unstoredGroupIdRef.current)) {
                    console.warn('group message is for another group; discarded');
                    return;
                }

                // Success: clear any prior warning and append the decrypted message.
                setDecryptionWarning('');
                const senderId = toHex(sender.publicBytes);
                // A message this member already delivered is shown once, however
                // it arrives again (re-sealed, re-signed or replayed) and across
                // reloads: the message ID is under the encryption and is stored
                // with the message.
                setMessages((prev) =>
                    prev.some((m) => m.messageId === payload.messageId && m.senderId === senderId)
                        ? prev
                        : [
                              ...prev,
                              {
                                  id: Math.random().toString(36).slice(2),
                                  plaintext: payload.text,
                                  timestamp: Date.now(),
                                  decryptResults: {},
                                  sentByMe: false,
                                  senderId,
                                  senderLabel: shortSenderLabel(sender.publicBytes),
                                  messageId: payload.messageId,
                                  groupId: groupFingerprint(knownMembersRef.current),
                              },
                          ],
                );
            } catch (e) {
                // NotFound / Expired = empty mailbox, a normal condition. Do not
                // log, do not show a warning, do not crash.
                const msg = e instanceof Error ? e.message : String(e);
                if (msg === 'NotFound' || msg === 'Expired') return;
                // Unexpected transport errors: log at warn level (not error — the
                // loop retries on the next interval) but do not crash the UI.
                console.warn('pickup_envelope poll failed', { error: msg });
            } finally {
                pollInFlightRef.current = false;
                // Kept mail is read one after another, not one per interval,
                // but never without end: past the budget the interval takes over.
                if (isFromHeldMail && heldMailBudget > 0) {
                    heldMailBudget -= 1;
                    void pollOnce();
                }
            }
        }

        timer = setInterval(() => {
            void pollOnce();
        }, POLL_INTERVAL_MS);

        // Also fire one immediate poll so we don't wait a full interval on mount.
        void pollOnce();

        return () => {
            cancelled = true;
            if (timer) clearInterval(timer);
        };
        // eslint-disable-next-line react-hooks/exhaustive-deps
    }, [identityProp, selfRecipientId, accountHandle, deviceId]);

    const createGroup = () => {
        if (!selfIdentity) return;
        const newGroup = group_create(selfIdentity);
        // The ID is chosen here, not by the store, so the group's records have
        // somewhere to go from this moment on; listing it in the index is the
        // first write, and every later write of this group waits for it.
        const gate = gateRef.current;
        // A listed group with nothing loaded (it never got a member) is reused,
        // so creating again does not pile up empty groups in the list.
        const isReusingListedGroup = activeGroupIdRef.current !== null && !groupRef.current;
        // The ID is derived from this client's key and a fresh salt, so a
        // person invited later can check who made the group. A group whose ID
        // cannot be derived still works, but nobody can be invited to it.
        let made: ReturnType<typeof newGroupOrigin> | null = null;
        try {
            if (selfRecipientId) made = newGroupOrigin(selfRecipientId);
        } catch {
            console.warn('group: no ID could be derived, so this group cannot send invitations');
        }
        if (gate && loadedRef.current && made) {
            // A listed group that is reused has nothing stored but its name,
            // and takes the derived ID in place of the one it was listed with.
            const { groupId, origin } = made;
            const listedId = isReusingListedGroup ? activeGroupIdRef.current : null;
            activeGroupIdRef.current = groupId;
            groupListedRef.current = saveGroupOrigin(gate, groupId, origin)
                .then(async () => {
                    if (listedId !== null) await replaceGroupId(gate, listedId, groupId);
                    else await addGroup(gate, DEFAULT_GROUP_NAME, groupId);
                    onGroupListedRef.current?.();
                });
            groupListedRef.current.catch(() => {});
        } else if (gate && loadedRef.current && !isReusingListedGroup) {
            const groupId = newGroupId();
            activeGroupIdRef.current = groupId;
            groupListedRef.current = addGroup(gate, DEFAULT_GROUP_NAME, groupId).then(() => {
                onGroupListedRef.current?.();
            });
            groupListedRef.current.catch(() => {});
        }
        setGroup(newGroup);
        setRealMembers([]);
        setMessages([]);
        void persistGroupState([], newGroup);
    };

    // Invite a person who was just added. Only a group's creator invites
    // (inviteToGroup sends nothing for any other group). The person is in the
    // group either way, so a failed invitation is reported, not undone.
    const inviteMember = (recipientId: string, members: RealMember[]) =>
        queueMembershipChange(() => sendInvite(recipientId, members));

    // Messages about a change to the member list go out one change at a time.
    // Each change reads the group's revision and stores the next one, so two
    // changes running at once could give one revision to two different lists.
    const membershipQueueRef = useRef<Promise<void>>(Promise.resolve());
    const queueMembershipChange = (tell: () => Promise<void>): Promise<void> => {
        // Neither kind of change rejects: each reports its own failure.
        membershipQueueRef.current = membershipQueueRef.current.then(tell);
        return membershipQueueRef.current;
    };

    // Tell the remaining members, and the removed person, that the creator
    // removed someone. The list without them takes a new revision, so a list
    // from before the removal can never put them back. Only a group's creator
    // sends one (publishMembers sends nothing for any other group).
    const tellOfRemoval = async (removedId: string, members: RealMember[]) => {
        const gate = gateRef.current;
        const groupId = activeGroupIdRef.current;
        const transport = controlTransportRef.current;
        if (!gate || !groupId || !transport || !selfIdentity || !selfRecipientId) return;
        try {
            await groupListedRef.current;
            const notTold = await publishMembers({
                gate,
                identity: selfIdentity,
                selfRecipientId,
                groupId,
                members: [selfRecipientId, ...members.map((member) => member.recipientId)],
                recipients: [...members.map((member) => member.recipientId), removedId],
                isNewRevision: true,
                transport,
            });
            if (notTold !== 'not-creator' && notTold.length > 0) {
                setPeerError('Removed, but some people could not be told. They will learn of it with the next change.');
            }
        } catch {
            setPeerError('Removed, but the others could not be told.');
        }
    };

    const sendInvite = async (recipientId: string, members: RealMember[]) => {
        const gate = gateRef.current;
        const groupId = activeGroupIdRef.current;
        const transport = controlTransportRef.current;
        if (!gate || !groupId || !transport || !selfIdentity || !selfRecipientId) return;
        try {
            await groupListedRef.current;
            await inviteToGroup({
                gate,
                identity: selfIdentity,
                selfRecipientId,
                groupId,
                members: [selfRecipientId, ...members.map((member) => member.recipientId)],
                recipientId,
                transport,
            });
        } catch {
            setPeerError('Added, but the invitation could not be sent. Remove them and add them again to retry.');
        } finally {
            setInviteAttempts((count) => count + 1);
        }
        // The invitation gave this change its revision; the people already in
        // the group are sent the same list at that revision. The change has
        // been made, so someone who could not be told is reported.
        try {
            const notTold = await publishMembers({
                gate,
                identity: selfIdentity,
                selfRecipientId,
                groupId,
                members: [selfRecipientId, ...members.map((member) => member.recipientId)],
                recipients: members.map((member) => member.recipientId).filter((id) => id !== recipientId),
                isNewRevision: false,
                transport,
            });
            if (notTold !== 'not-creator' && notTold.length > 0) {
                setPeerError('Added, but some members could not be told. They will learn of it with the next change.');
            }
        } catch {
            setPeerError('Added, but the other members could not be told.');
        }
    };

    // Add a real peer by recipient ID: look up their prekey bundle via the
    // relay transport, extract the identity key, and pass it to group_add_member.
    const addPeer = async () => {
        const trimmedId = peerIdInput.trim();
        if (!group || !trimmedId || addingPeer) return;
        // Don't add the same recipient ID twice.
        if (realMembers.some((m) => m.recipientId === trimmedId)) return;

        // If the peer was previously removed, re-add them using the known key
        // (no new lookup needed) and clear them from the removed list.
        const previouslyRemoved = removedRealMembers.find((m) => m.recipientId === trimmedId);
        if (previouslyRemoved) {
            const newGroup = group_add_member(group, previouslyRemoved.publicBytes);
            setGroup(newGroup);
            const updatedMembers = [...realMembers, previouslyRemoved];
            setRealMembers(updatedMembers);
            setRemovedRealMembers((prev) => prev.filter((m) => m.recipientId !== trimmedId));
            setPeerIdInput('');
            void persistGroupState(updatedMembers, newGroup);
            await inviteMember(trimmedId, updatedMembers);
            return;
        }

        setAddingPeer(true);
        setPeerError(null);
        try {
            let bundleBytes: Uint8Array;
            try {
                bundleBytes = await runTransportOp(() =>
                    sendTransportRef.current.lookupPrekey(trimmedId),
                );
            } catch {
                setPeerError('Peer not found');
                return;
            }

            let identityKey: Uint8Array;
            try {
                identityKey = bundle_identity_key_bytes(bundleBytes);
            } catch (e) {
                setPeerError(`Invalid prekey bundle: ${e instanceof Error ? e.message : String(e)}`);
                return;
            }

            // One key, one member. A second member holding a key that is
            // already in the group could only be a copy of that member's
            // public bundle published under another ID, and a signed message
            // must have exactly one member it can be from.
            if (realMembers.some((m) => bytesEqual(m.publicBytes, identityKey))) {
                setPeerError('This key already belongs to a member of the group');
                return;
            }

            // A recipient ID is its owner's identity key, so the relay's answer
            // can be checked against what the user typed. Without this a relay
            // could hand back someone else's bundle and put that person in the
            // group under this ID.
            const namedKey = recipientIdToPublicBytes(trimmedId);
            if (namedKey === null || !bytesEqual(namedKey, identityKey)) {
                setPeerError('The relay returned a key that does not belong to this recipient ID');
                return;
            }

            const newGroup = group_add_member(group, identityKey);
            const newMember: RealMember = { recipientId: trimmedId, publicBytes: identityKey };
            const updatedMembers = [...realMembers, newMember];
            setGroup(newGroup);
            setRealMembers(updatedMembers);
            setPeerIdInput('');
            void persistGroupState(updatedMembers, newGroup);
            await inviteMember(trimmedId, updatedMembers);
        } catch (e) {
            setPeerError(e instanceof Error ? e.message : String(e));
        } finally {
            setAddingPeer(false);
        }
    };

    // Remove a real peer by recipient ID. Removing a member who was already
    // removed is a no-op (group_remove_member's core contract is infallible —
    // it simply doesn't match), not an error.
    const removePeer = (recipientId: string) => {
        if (!group) return;
        const member = realMembers.find((m) => m.recipientId === recipientId);
        if (!member) return; // already removed — no-op, not an error
        const updatedGroup = removeFromGroup(group, member);
        setGroup(updatedGroup);
        const updatedMembers = realMembers.filter((m) => m.recipientId !== recipientId);
        setRealMembers(updatedMembers);
        setRemovedRealMembers((prev) =>
            prev.some((m) => m.recipientId === recipientId) ? prev : [...prev, member],
        );
        void persistGroupState(updatedMembers, updatedGroup);
        void queueMembershipChange(() => tellOfRemoval(recipientId, updatedMembers));
    };

    // The group handle with `member`, and every device key tracked for them,
    // removed.
    const removeFromGroup = (handle: GroupHandle, member: RealMember): GroupHandle => {
        const recipientId = member.recipientId;
        let updatedGroup = group_remove_member(handle, member.publicBytes);
        // Evict the removed member's tracked device keys now. Leaving them for
        // the next send would keep a removed member's linked devices able to
        // decrypt that message; the send-time sweep is the second line of
        // defence, not the first. The sender's own key is never tracked, but
        // guard it explicitly so a corrupt persisted record cannot remove it.
        // Collect the entries first: if a removal throws, the handle is
        // unchanged, so the tracking that matches it must be too.
        const selfPublicBytes = selfIdentity?.public_bytes();
        const purgedKeys: string[] = [];
        for (const [hex, tracked] of rosterDeviceKeysRef.current) {
            if (tracked.accountHandle !== recipientId) continue;
            purgedKeys.push(hex);
            if (selfPublicBytes && bytesEqual(tracked.identityKey, selfPublicBytes)) continue;
            // The member's account key was removed above; a tracked device-0
            // entry for the same key would only rotate the chain again.
            if (bytesEqual(tracked.identityKey, member.publicBytes)) continue;
            updatedGroup = group_remove_member(updatedGroup, tracked.identityKey);
        }
        for (const hex of purgedKeys) rosterDeviceKeysRef.current.delete(hex);
        return updatedGroup;
    };

    // Bring the group in line with the member list its creator published:
    // once loaded, and whenever a newer list has been stored. The list was
    // checked when it was accepted (from the creator, newer than the last).
    useEffect(() => {
        if (!ready) return;
        let cancelled = false;
        void (async () => {
            const gate = gateRef.current;
            const groupId = activeGroupIdRef.current;
            if (!gate || !groupId || !selfRecipientId) return;
            let published;
            try {
                published = await loadPublishedMembers(gate, groupId);
            } catch {
                console.warn('group: the stored member list could not be read');
                return;
            }
            const held = groupRef.current;
            if (cancelled || published === null || !held) return;
            const next = withPublishedMembers(published, selfRecipientId, held, knownMembersRef.current, removeFromGroup);
            if (next === null) return;
            setGroup(next.group);
            setRealMembers(next.members);
            setRemovedRealMembers((prev) => prev.filter((m) => !next.added.includes(m.recipientId)));
            void persistGroupState(next.members, next.group);
        })();
        return () => {
            cancelled = true;
        };
    }, [ready, membershipRefreshToken]);

    // Re-add a previously-removed real peer. The public key is already known
    // (looked up when first added), so no new lookupPrekey call is needed.
    const reAddPeer = (recipientId: string) => {
        if (!group) return;
        const member = removedRealMembers.find((m) => m.recipientId === recipientId);
        if (!member) return;
        const newGroup = group_add_member(group, member.publicBytes);
        setGroup(newGroup);
        const updatedMembers = [...realMembers, member];
        setRealMembers(updatedMembers);
        setRemovedRealMembers((prev) => prev.filter((m) => m.recipientId !== recipientId));
        void persistGroupState(updatedMembers, newGroup);
        void inviteMember(recipientId, updatedMembers);
    };

    const send = async () => {
        if (!group || !selfIdentity || !input.trim()) return;
        const selfPublicBytes = selfIdentity.public_bytes();

        // The text travels with its author, group and a fresh message ID under
        // the encryption (see group_wire.ts). Built first, so text that cannot
        // be sent changes nothing. A group with nowhere to be stored has no ID
        // of its own and gets one for as long as the page is open. The member
        // list has no revisions yet, so every message names the first.
        const frameGroupId = activeGroupIdRef.current ?? (unstoredGroupIdRef.current ??= newGroupId());
        let plaintextBytes: Uint8Array;
        try {
            plaintextBytes = encodeGroupPayload({
                groupId: frameGroupId,
                senderKey: selfPublicBytes,
                messageId: newGroupId(),
                revision: 1,
                sentAt: Date.now(),
                text: input,
            });
        } catch {
            setSendError('This message contains text that cannot be sent');
            return;
        }

        // ── GF-2: reconcile the roster to the recipient device set ──────────
        // A group message is addressed per device, not per account: the sender
        // seals the per-message key to every identity key in the group roster,
        // so a device that is not in the roster gets no wrapper and cannot
        // decrypt, while a revoked device that is still in the roster keeps
        // receiving wrappers. The roster is therefore reconciled to the
        // resolved recipient set before every send.
        //
        // Reconciliation is UNCONDITIONAL. It must not be skipped just because
        // no discovery transport was injected: the recipient-limit check and
        // the roster/floor persistence are security-relevant regardless, and a
        // transport-less caller simply resolves every member to its bare
        // handle (the resolver's documented fallback).
        const discoveryTransport = discoveryRef.current;
        const ownHandle = ownAccountHandleRef.current ?? selfRecipientId ?? '';

        // A roster key that is not a well-formed 33-byte 0x05 identity key
        // cannot be looked up or addressed. Rather than failing the whole send
        // (which would make one bad roster entry a denial of service), such a
        // member is resolved as "no list available": it keeps its bare handle
        // and is reported in `unresolvedMembers`, exactly as a member with no
        // published list is.
        const resolvableMembers = realMembers.filter((member) =>
            isWellFormedIdentityKey(member.publicBytes),
        );
        const malformedMembers = realMembers.filter(
            (member) => !isWellFormedIdentityKey(member.publicBytes),
        );

        let resolved: Awaited<ReturnType<typeof resolveGroupRecipients>>;
        try {
            resolved = await resolveGroupRecipients({
                members: resolvableMembers.map((member) => ({
                    accountHandle: member.recipientId,
                    identityKey: member.publicBytes,
                })),
                ownDevices: ownDevicesRef.current
                    .filter((device) => isWellFormedIdentityKey(device.identityKey))
                    .map((device) => ({
                        deviceId: device.deviceId,
                        identityKey: device.identityKey,
                    })),
                ownAccountHandle: ownHandle,
                currentDeviceId: currentDeviceIdRef.current,
                ownIdentityKey: selfPublicBytes,
                discovery: discoveryTransport ?? NO_DISCOVERY,
                heldVersions: deviceListVersionsRef.current,
                heldLists: heldDeviceListsRef.current,
            });
        } catch (e) {
            // A bad held version or an ambiguous duplicate handle: fail closed
            // and send nothing rather than address a half-resolved fan-out.
            setError(
                `Could not resolve group recipients; message not sent: ${
                    e instanceof Error ? e.message : String(e)
                }`,
            );
            return;
        }

        // Members whose roster key is malformed still need an address, and the
        // resolver never saw them, so add their bare handle back here. They are
        // reported as unresolved, matching the resolver's own fallback.
        for (const member of malformedMembers) {
            resolved.recipients.push({
                accountHandle: member.recipientId,
                deviceId: 0,
                identityKey: member.publicBytes,
                address: member.recipientId,
            });
            resolved.unresolvedMembers.push(member.recipientId);
        }

        // The wire format caps a group at 255 wrapper recipients. Exceeding it
        // would produce an envelope the relay (and every recipient) rejects, so
        // refuse before anything is encrypted, persisted, or sent.
        if (resolved.recipients.length > MAX_GROUP_RECIPIENTS) {
            setError(
                `Group has ${resolved.recipients.length} recipient devices, which exceeds the ` +
                    `${MAX_GROUP_RECIPIENTS}-recipient limit; message not sent.`,
            );
            return;
        }

        // ── Merge the applied versions into the durable floor ───────────────
        // Monotonic per handle: keep the greater of the floor already held and
        // the version just applied. A resolution can never lower a floor, and
        // handles this resolution did not touch keep their existing entry.
        const mergedHeldVersions = new Map(deviceListVersionsRef.current);
        for (const [handle, version] of resolved.appliedVersions) {
            const held = mergedHeldVersions.get(handle);
            if (held === undefined || version > held) {
                mergedHeldVersions.set(handle, version);
            }
        }
        // One snapshot for both the in-memory ref and persistence, so the two
        // can never diverge.
        deviceListVersionsRef.current = mergedHeldVersions;

        // Cache the contents of every list this resolution applied, so the next
        // send can resolve the same recipients even though the floor now makes
        // those lists "not newer". Monotonic by version, like the floor.
        for (const [handle, list] of resolved.appliedLists) {
            const held = heldDeviceListsRef.current.get(handle);
            if (held === undefined || list.version > held.version) {
                heldDeviceListsRef.current.set(handle, list);
            }
        }

        // ── Reconcile the group handle's roster to those keys ───────────────
        // `group_add_member` appends a key and `group_remove_member` removes one
        // (rotating the chain key), so the handle is brought in line with the
        // recipient set before it encrypts. The reconcile is pure and builds a
        // new tracked set; nothing is committed until the roster is persisted.
        const previousTrackedRosterKeys = rosterDeviceKeysRef.current;
        let reconciled: GroupHandle;
        let nextTrackedRosterKeys: Map<string, TrackedRosterKey>;
        try {
            const result = reconcileRoster({
                group,
                selfPublicBytes,
                recipients: resolved.recipients,
                memberKeys: realMembers.map((member) => member.publicBytes),
                unresolvedHandles: new Set(resolved.unresolvedMembers),
                tracked: previousTrackedRosterKeys,
            });
            reconciled = result.group;
            nextTrackedRosterKeys = result.tracked;
        } catch (e) {
            // Reconciliation could not be completed: fail closed rather than
            // encrypt against a roster that does not match the recipient set.
            setError(
                `Could not reconcile the group roster; message not sent: ${
                    e instanceof Error ? e.message : String(e)
                }`,
            );
            return;
        }
        rosterDeviceKeysRef.current = nextTrackedRosterKeys;

        // ── Persist the reconciled roster AND the floor BEFORE encrypting ───
        // A skipped ratchet step is safe; a reused message key is not, and a
        // floor that was applied but never saved would let a replayed list
        // through on the next send. A failed save aborts the send.
        if (!(await persistGroupState(realMembers, reconciled))) {
            // The reconcile was not saved either, so `group` still carries the
            // old roster: roll the tracking back with it.
            rosterDeviceKeysRef.current = previousTrackedRosterKeys;
            setError('Could not save session state; message not sent');
            return;
        }

        let ciphertext: Uint8Array;
        let frame: Uint8Array;
        try {
            ciphertext = group_encrypt(reconciled, selfIdentity, plaintextBytes);
            // Signed by this device, so a receiver can tell which member's
            // device sent it: the ciphertext alone can be built by anyone who
            // knows the members' public keys.
            frame = signGroupFrame(selfIdentity, frameGroupId, ciphertext);
        } catch (e) {
            // `setGroup` never ran, so the in-memory handle still holds the
            // keys the reconcile evicted. Keep the tracking entries that match
            // it — dropping them would make those keys permanently
            // un-evictable, and the next send would re-persist the stale
            // roster.
            rosterDeviceKeysRef.current = previousTrackedRosterKeys;
            setError(e instanceof Error ? e.message : String(e));
            return;
        }
        setGroup(reconciled);
        // The ratchet advanced on encrypt, so re-persist the new position. The
        // roster and floor were already written above; this second write keeps
        // the blob in step with the ciphertext that is about to leave.
        if (!(await persistGroupState(realMembers, reconciled))) {
            setError('Could not save session state; message not sent');
            return;
        }
        // ── GF-3: fan the one ciphertext out to every recipient DEVICE ──────
        // A group envelope carries ONE ciphertext whose per-message key is
        // wrapped separately for each roster identity key. That ciphertext is
        // encrypted once, then sealed separately to each device's identity key
        // before delivery (`sealGroupCiphertext`), so the relay sees neither the
        // roster nor identical bytes across mailboxes. The bare handle is used
        // for device 0 and `${handle}:${deviceId}` for each linked device
        // (including the sender's own other devices, which the resolver emits).
        // A device whose copy cannot be sealed is reported as a failed device
        // and is sent nothing.
        //
        // Nothing here re-encrypts or re-persists per device: the ratchet
        // advanced once, above, and the blob was saved once. The fan-out only
        // seals and delivers.
        //
        // GRP-7: the fan-out is AWAITED and its per-member outcome is recorded
        // rather than swallowed by a fire-and-forget `.catch(console.warn)`.
        // Failures are collected per device, so one device's relay failure is
        // not reported as a blanket failure of a send that did reach the
        // others, and a rejected delivery is never counted as a success.
        const sealingKeys = sealingKeysByAddress(resolved.recipients);
        const fanout = await fanOutGroupCiphertext({
            plan: planGroupFanout(resolved.recipients),
            ciphertext: frame,
            // Async so a synchronous seal failure becomes a rejection that
            // `fanOutGroupCiphertext` collects for this device alone.
            send: async (address, bytes) => {
                const sealed = sealGroupCiphertext(sealingKeys, address, bytes);
                await runTransportOp(() => sendTransportRef.current.sendEnvelope(address, sealed));
            },
            onDeviceFailure: ({ address, error }) => {
                // Only the address and the error class: an address is a public
                // mailbox id, and a transport error message is not guaranteed
                // to be free of payload detail.
                console.warn('sendEnvelope failed for group recipient device', {
                    address,
                    errorClass: error instanceof Error ? error.constructor.name : typeof error,
                });
            },
            // A member that has never published a device list is a
            // single-device account, so it is left out of the primary-only note.
            unresolvedMembers: resolved.unresolvedMembers.filter(
                (handle) => !resolved.neverListedMembers.includes(handle),
            ),
            // The sender's own other devices are delivery targets, not members:
            // excluding the handle keeps `sendTotal` equal to the real member
            // count and keeps an own-device failure out of `sendFailures`.
            ownAccountHandle: ownHandle,
        });
        const { sendStatus, sendFailures, sendTotal, failureMessage } = fanout;
        // A member whose device list could not be used is only reachable at its
        // primary device. Say so without naming keys or list contents.
        const primaryOnlyNote =
            fanout.primaryOnlyMembers.length > 0
                ? ` Only the primary device of ${fanout.primaryOnlyMembers.length} member(s) could be reached.`
                : '';
        setSendError(
            sendStatus === 'sent'
                ? primaryOnlyNote.trim() || null
                : sendStatus === 'partial'
                  ? `Sent to ${sendTotal - sendFailures} of ${sendTotal} members.${primaryOnlyNote}`
                  : `Failed to send: ${failureMessage ?? 'relay unavailable'}`,
        );
        setMessages((prev) => [
            ...prev,
            {
                id: Math.random().toString(36).slice(2),
                plaintext: input,
                timestamp: Date.now(),
                decryptResults: {},
                sentByMe: true,
                groupId: groupFingerprint(realMembers),
                sendStatus,
                sendFailures,
                sendTotal,
                sendError: failureMessage,
            },
        ]);
        setInput('');
    };

    return {
        ready,
        error,
        group,
        realMembers,
        removedRealMembers,
        messages,
        input,
        setInput,
        peerIdInput,
        setPeerIdInput,
        addingPeer,
        peerError,
        decryptionWarning,
        sendError,
        createGroup,
        addPeer,
        removePeer,
        reAddPeer,
        send,
        inviteAttempts,
    };
}
