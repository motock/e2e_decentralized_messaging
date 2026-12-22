/**
 * Primary-side device linking (web client, MD-11).
 *
 * The primary device scans a new device's QR payload, derives the *link key*
 * the new device published its prekey bundle under, fetches that bundle, and —
 * only after confirming the bundle really belongs to the identity key the QR
 * named — appends the device to the account's signed device list and publishes
 * the next version (spec/v0.md §8.3).
 *
 * Security properties:
 *  - **The relay is not trusted for identity binding.** The bundle is looked up
 *    under the derived link key, and its identity key must byte-match the
 *    scanned QR key. A mismatch throws before anything is signed or published,
 *    so a bundle for a *different* identity cannot get a device into the signed
 *    list. This binds the bundle to the scanned identity key; it does **not**
 *    authenticate the bundle's prekeys — `bundle_identity_key_bytes` does not
 *    check signatures, so a relay can still serve a same-identity bundle with
 *    substituted prekeys (a denial of service, not an impersonation). Verifying
 *    the signed-prekey/Kyber signatures before signing is a follow-up.
 *  - **No duplicate identity keys.** The new device's identity key is compared
 *    against every existing entry, device 0 included, and a match rejects before
 *    signing. `FanoutSession::establish_from_bundles` rejects a list carrying one
 *    identity under two device ids (`FanoutError::DuplicateIdentity`), so
 *    publishing one would break every sender's fan-out to the account. This also
 *    stops a re-scan of the same QR from re-adding a device under its old key
 *    (spec/v0.md §8.4). Re-adding a *revoked* device whose key is no longer in
 *    the list needs local revocation state, which this module does not hold —
 *    that is a follow-up, not something this check can cover.
 *  - **No fallback bundle.** A missing bundle (`NotFound`) rejects the whole
 *    request; there is no synthesized or cached bundle path.
 *  - **The current list is verified, never trusted for authenticity.**
 *    `currentListBytes` is run through `verify_device_list` against the primary's
 *    public identity key before its entries or version are used, so a tampered
 *    list cannot seed the next version. Verification proves *authenticity*, not
 *    *freshness*: a relay can serve an older validly-signed list, or answer
 *    `NotFound` so the caller starts from version 0 and drops every device but
 *    the primary. Callers that hold a version MUST pass `heldVersion`: the
 *    freshness gate runs on **both** paths — against the verified version, and
 *    against `0` when no list was supplied — so either rollback is rejected
 *    before signing (§8.4). Without `heldVersion` this function cannot detect a
 *    replay.
 *  - **Device 0 is preserved.** The primary is itself a fan-out recipient, so
 *    every published list contains device 0 exactly once.
 *  - **No sensitive data in logs or errors.** Identity keys, private bytes,
 *    link keys, and prekey bundles are never logged, and thrown messages name
 *    only the structural failure.
 *  - **The link response is bound to the scanned identity too.** The response
 *    carries the account handle, the assigned device id, the primary's identity
 *    key, and the signed list, so `sendLinkResponse` re-checks the bundle's
 *    identity key against the scanned key before establishing a session. A
 *    relay that substitutes a bundle for an attacker-controlled identity gets
 *    nothing: the response is never encrypted to it.
 */

import * as wasm from '../../../core/bindings/wasm/pkg/index.js';
import type { IdentityHandle } from '../../../core/bindings/wasm/pkg/index.js';
import { ensureWasmInit } from './wasm_init';
import { recipientIdFromPublicBytes } from './identity';
import {
    publishSignedDeviceList,
    toConversationDeviceList,
    type DiscoveryTransport,
} from './discovery';

/**
 * The signed-device-list bindings this module needs that the checked-in
 * ambient fallback (`wasm-bindings.d.ts`) does not declare (MD-3).
 *
 * Declared locally and reached through a cast, mirroring `discovery.ts` and
 * `link_new_device.ts` — the ambient declaration file is deliberately left
 * untouched. When `prepare-wasm` has run, wasm-pack's generated `index.d.ts`
 * declares these functions and the cast below is a no-op.
 */
interface DeviceListBindings {
    /** Sign a versioned list; returns the on-the-wire blob. */
    sign_device_list(
        primaryPrivateBytes: Uint8Array,
        version: bigint,
        packedEntries: Uint8Array,
    ): Uint8Array;
    /** `u64_le(version) || packed entries`, verified against `expectedAccount`. */
    verify_device_list(bytes: Uint8Array, expectedAccount: Uint8Array): Uint8Array;
    /** Derive the relay lookup handle for a device's identity key. */
    derive_link_key(identityKey: Uint8Array): string;
}

const deviceListWasm = wasm as unknown as DeviceListBindings;

/** Bytes of the `u64_le` version prefix `verify_device_list` prepends. */
const VERSION_PREFIX_LEN = 8;

/** The transport surface linking needs. `RelayTransport` satisfies it. */
export interface LinkPrimaryTransport extends DiscoveryTransport {
    /** Fetch the prekey bundle published under `recipientId`. Throws on `NotFound`. */
    lookupPrekey(recipientId: string): Promise<Uint8Array>;
}

/** One device in the account's list, as carried by the packed entry buffer. */
export interface DeviceListEntryInput {
    deviceId: number;
    identityKey: Uint8Array;
    bundleBytes: Uint8Array;
}

/** Arguments to {@link buildAndPublishLinkedList}. */
export interface BuildAndPublishLinkedListArgs {
    /** Relay transport used for the bundle lookup and the list publication. */
    transport: LinkPrimaryTransport;
    /** The scanned QR payload encoding the new device's 33-byte identity key. */
    qrPayload: string;
    /** The account primary's identity handle (signs the list). */
    primaryIdentityHandle: IdentityHandle;
    /** The primary's own prekey bundle, included as device 0. */
    primaryBundleBytes: Uint8Array;
    /** The currently published signed list, or `null` when none exists yet. */
    currentListBytes: Uint8Array | null;
    /**
     * The list version this device already holds, or `null`/omitted when it
     * holds none.
     *
     * `verify_device_list` proves authenticity, not freshness, so a relay can
     * serve an older validly-signed list — or no list at all, which would make
     * this function start from version 0 and drop every device but the primary.
     * When this is supplied the effective current version (the verified version,
     * or `0` when `currentListBytes` is `null`) must be `>= heldVersion`,
     * otherwise the request is rejected before signing (spec/v0.md §8.4).
     * Callers that track a version MUST pass it — this function has no other way
     * to detect a rollback. A value that is not a non-negative safe integer is
     * rejected rather than silently disabling the guard.
     */
    heldVersion?: number | null;
    /** Relay handle the signed list is published under. */
    accountHandle: string;
}

/** The outcome of a successful link: the published list and the new device's data. */
export interface BuildAndPublishLinkedListResult {
    /** Version of the list that was published. */
    version: number;
    /** Device id assigned to the new device. */
    deviceId: number;
    /** The signed on-the-wire blob that was published. */
    signedListBytes: Uint8Array;
    /** The new device's 33-byte identity key (from the QR payload). */
    newDeviceIdentityKey: Uint8Array;
    /** Safety number between the primary and the new device. */
    safetyNumber: string;
    /** Relay lookup handle the new device's bundle was published under. */
    linkKey: string;
    /**
     * The bundle of the new device's linking handshake session, fetched from under the
     * link key. Only for encrypting the link response; it is not the bundle in the list.
     */
    newDeviceBundle: Uint8Array;
    /**
     * The full entry set that was signed and published — device 0 plus every
     * linked device, including the new one. Exposed so the scan path can hand
     * the caller exactly what it signed without re-parsing or re-verifying the
     * blob. A required, enumerable part of the result.
     */
    devices: DeviceListEntryInput[];
}

/**
 * The next device id for a list: `1` when no entry has an id `>= 1`, otherwise
 * the largest such id plus one. Never returns `0` — that id is the primary's.
 *
 * Does not mutate `entries`.
 */
export function nextDeviceId(entries: { deviceId: number }[]): number {
    let max = 0;
    for (const entry of entries) {
        if (entry.deviceId >= 1 && entry.deviceId > max) {
            max = entry.deviceId;
        }
    }
    return max + 1;
}

/**
 * Reject a rollback before anything is signed (spec/v0.md §8.4).
 *
 * `verify_device_list` proves a list was signed by the primary; it says nothing
 * about freshness, so a relay can serve an older validly-signed list. It can
 * also answer `NotFound`, which makes the caller start from version 0 and drop
 * every device but the primary — the same rollback by another route. Both
 * branches of {@link buildAndPublishLinkedList} therefore run this check, with
 * `currentVersion` being the verified version or `0` when no list was supplied.
 *
 * A `heldVersion` that is not a non-negative safe integer is rejected rather
 * than silently disabling the guard (`NaN` compares false against everything).
 */
function assertFresh(currentVersion: number, heldVersion: number | null): void {
    if (heldVersion === null) {
        return;
    }
    if (!Number.isSafeInteger(heldVersion) || heldVersion < 0) {
        throw new Error('link request: held version is not a valid list version');
    }
    if (currentVersion < heldVersion) {
        throw new Error('link request: current list is older than the version already held');
    }
}

/**
 * Verify the link request and publish the signed version+1 device list.
 *
 * Steps, in order:
 *  1. decode the QR payload to the new device's 33-byte identity key;
 *  2. derive the link key and fetch the bundle published under it;
 *  3. require the bundle's identity key to byte-match the QR key — throw on any
 *     difference, before signing or publishing;
 *     then fetch the bundle the new device receives its mail with, from under
 *     its own recipient id, and hold it to the same identity check;
 *  4. take the entries from the *verified* current list, or seed device 0 from
 *     the primary's own key and bundle when there is no list yet;
 *  5. reject if the new identity key is already in the list (device 0 included);
 *  6. append the new device, with its everyday bundle, at `nextDeviceId(entries)`;
 *  7. sign at `(current version or 0) + 1` with the primary's private bytes;
 *  8. publish the signed blob under `accountHandle`.
 *
 * Lookup, verification, and mismatch errors propagate unchanged: nothing is
 * published on any failure path.
 *
 * @throws if the QR payload is malformed, the bundle is missing, the bundle's
 *   identity key differs from the QR key, the new identity key is already in the
 *   list, the current list fails verification or is older than `heldVersion`, or
 *   signing/publishing fails.
 */
export async function buildAndPublishLinkedList(
    args: BuildAndPublishLinkedListArgs,
): Promise<BuildAndPublishLinkedListResult> {
    const {
        transport,
        qrPayload,
        primaryIdentityHandle,
        primaryBundleBytes,
        currentListBytes,
        heldVersion = null,
        accountHandle,
    } = args;

    await ensureWasmInit();

    // 1. The scanned QR names the new device's identity key.
    const newDeviceIdentityKey = wasm.decode_device_qr(qrPayload);

    // 2. The bundle lives under the derived link key, never under the identity key.
    const linkKey = deviceListWasm.derive_link_key(newDeviceIdentityKey);
    const newDeviceBundle = await transport.lookupPrekey(linkKey);

    // 3. The relay's bundle must belong to the identity the QR named. Any
    //    difference rejects the request before anything is signed or published.
    const bundleIdentityKey = wasm.bundle_identity_key_bytes(newDeviceBundle);
    if (!bytesEqual(bundleIdentityKey, newDeviceIdentityKey)) {
        throw new Error('link request: bundle identity key does not match the scanned key');
    }

    // The bundle under the link key belongs to a session the new device made only for this
    // handshake. Senders fan out to the bundle in the list, and the device decrypts its mail
    // with its everyday session, so the list carries that session's bundle: the one the
    // device publishes under its own recipient id. No fallback to the handshake bundle.
    const everydayBundle = await transport.lookupPrekey(
        recipientIdFromPublicBytes(newDeviceIdentityKey),
    );
    if (!bytesEqual(wasm.bundle_identity_key_bytes(everydayBundle), newDeviceIdentityKey)) {
        throw new Error(
            'link request: everyday bundle identity key does not match the scanned key',
        );
    }

    const primaryPublicBytes = primaryIdentityHandle.public_bytes();

    // 4. Entries come from the verified current list, or from device 0 alone.
    let entries: DeviceListEntryInput[];
    let currentVersion: number;
    if (currentListBytes === null) {
        entries = [
            {
                deviceId: 0,
                identityKey: primaryPublicBytes,
                bundleBytes: primaryBundleBytes,
            },
        ];
        currentVersion = 0;
        // No list from the relay is indistinguishable from a relay that answered
        // `NotFound`: starting at version 0 would drop every device but the
        // primary, so the freshness gate must run here too.
        assertFresh(currentVersion, heldVersion);
    } else {
        const verified = deviceListWasm.verify_device_list(currentListBytes, primaryPublicBytes);
        currentVersion = readVersion(verified);
        assertFresh(currentVersion, heldVersion);
        const packedEntries = verified.subarray(VERSION_PREFIX_LEN);
        entries = toConversationDeviceList(currentVersion, packedEntries).devices.map(
            (device) => ({
                deviceId: device.deviceId,
                identityKey: device.identityKey,
                bundleBytes: device.bundleBytes,
            }),
        );
    }

    // 5. The new identity must not already be in the list. A duplicate identity
    //    under two device ids makes `FanoutSession::establish_from_bundles` fail
    //    for every sender, and re-adding a device under its old key is exactly
    //    what §8.4 forbids. Device 0 is included in the comparison.
    for (const entry of entries) {
        if (bytesEqual(entry.identityKey, newDeviceIdentityKey)) {
            throw new Error('link request: identity key is already present in the device list');
        }
    }

    // 6. Append the new device at the next free id.
    const deviceId = nextDeviceId(entries);
    const nextEntries: DeviceListEntryInput[] = [
        ...entries,
        { deviceId, identityKey: newDeviceIdentityKey, bundleBytes: everydayBundle },
    ];

    // 7. Sign the complete list at the next version.
    const version = currentVersion + 1;
    const signedListBytes = deviceListWasm.sign_device_list(
        primaryIdentityHandle.private_bytes(),
        BigInt(version),
        packEntries(nextEntries),
    );

    // 8. Publish the signed blob under the account handle.
    await publishSignedDeviceList(transport, accountHandle, signedListBytes);

    return {
        version,
        deviceId,
        signedListBytes,
        newDeviceIdentityKey,
        safetyNumber: wasm.derive_safety_number(primaryPublicBytes, newDeviceIdentityKey),
        linkKey,
        newDeviceBundle,
        devices: nextEntries,
    };
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

/** Byte equality for two byte arrays. Not constant-time; identity keys are public. */
function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
    if (a.length !== b.length) return false;
    let diff = 0;
    for (let i = 0; i < a.length; i += 1) {
        diff |= a[i] ^ b[i];
    }
    return diff === 0;
}

/** Read the `u64_le` version prefix `verify_device_list` prepends. */
function readVersion(verified: Uint8Array): number {
    if (verified.length < VERSION_PREFIX_LEN) {
        throw new Error('device list: verified buffer is truncated');
    }
    const view = new DataView(verified.buffer, verified.byteOffset, verified.byteLength);
    const raw = view.getBigUint64(0, true);
    if (raw > BigInt(Number.MAX_SAFE_INTEGER)) {
        throw new Error('device list: version exceeds the safe integer range');
    }
    return Number(raw);
}

/**
 * Pack entries for `sign_device_list`:
 * `u32_le(deviceId) | u32_le(identityLen) | identity | u32_le(bundleLen) | bundle`,
 * concatenated with no count prefix.
 */
function packEntries(entries: DeviceListEntryInput[]): Uint8Array {
    let size = 0;
    for (const entry of entries) {
        size += 4 + 4 + entry.identityKey.length + 4 + entry.bundleBytes.length;
    }

    const out = new Uint8Array(size);
    const view = new DataView(out.buffer);
    let pos = 0;
    for (const entry of entries) {
        // `setUint32` silently wraps, so an out-of-range id from a hostile list
        // would pack as a different id (2^32 packs as 0, colliding with the
        // primary and failing Rust structural validation). Reject instead.
        if (
            !Number.isSafeInteger(entry.deviceId) ||
            entry.deviceId < 0 ||
            entry.deviceId > 0xffffffff
        ) {
            throw new Error('device list: device id is out of range');
        }
        view.setUint32(pos, entry.deviceId, true);
        pos += 4;
        view.setUint32(pos, entry.identityKey.length, true);
        pos += 4;
        out.set(entry.identityKey, pos);
        pos += entry.identityKey.length;
        view.setUint32(pos, entry.bundleBytes.length, true);
        pos += 4;
        out.set(entry.bundleBytes, pos);
        pos += entry.bundleBytes.length;
    }
    return out;
}

// ---------------------------------------------------------------------------
// Sending the encrypted link response (MD-12)
// ---------------------------------------------------------------------------

/** The transport surface sending the link response needs. `RelayTransport` satisfies it. */
export interface LinkResponseTransport {
    /** Send an envelope to the relay store for later pickup. */
    sendEnvelope(recipientId: string, envelope: Uint8Array): Promise<void>;
}

/** Arguments to {@link sendLinkResponse}. */
export interface SendLinkResponseArgs {
    /** Relay transport used to deliver the encrypted response. */
    transport: LinkResponseTransport;
    /** Relay handle the new device is polling for its response. */
    linkKey: string;
    /** The new device's prekey bundle, as fetched from the relay. */
    newDeviceBundle: Uint8Array;
    /**
     * The new device's 33-byte identity key, as named by the scanned QR payload
     * (`BuildAndPublishLinkedListResult.newDeviceIdentityKey`).
     *
     * The relay is not trusted for identity binding: the bundle is fetched under
     * the derived link key, so a malicious relay can serve a bundle for an
     * attacker-controlled identity. The bundle's identity key must byte-match
     * this value before a session is established, mirroring step 3 of
     * {@link buildAndPublishLinkedList}. Without it the primary would encrypt
     * the account handle, the assigned device id, its own identity key and the
     * signed list to whoever controls the substituted bundle.
     */
    expectedNewDeviceIdentityKey: Uint8Array;
    /** The account primary's identity handle (establishes the sender session). */
    primaryIdentityHandle: IdentityHandle;
    /** Account handle the new device joins. */
    accountHandle: string;
    /** Device id assigned to the new device in the signed list. */
    deviceId: number;
    /** The signed device list blob the new device verifies. */
    signedListBytes: Uint8Array;
}

/** Lowercase hex for a byte array. Identity keys and signed lists are public. */
function bytesToHex(bytes: Uint8Array): string {
    let out = '';
    for (const byte of bytes) {
        out += byte.toString(16).padStart(2, '0');
    }
    return out;
}

/**
 * Send the new device the encrypted link response (spec/v0.md §8.3).
 *
 * Steps, in order:
 *  1. require the relay-supplied bundle's identity key to byte-match
 *     `expectedNewDeviceIdentityKey` (the key the scanned QR named) — a
 *     mismatch throws before anything is encrypted or sent. The relay is not
 *     trusted for identity binding, so without this check a substituted bundle
 *     would receive the response instead of the new device;
 *  2. establish a *sender* session from the new device's bundle with the
 *     primary's identity handle — a malformed bundle throws here, before
 *     anything is encrypted or sent;
 *  3. build the response payload `{accountHandle, deviceId,
 *     primaryPublicKeyHex, signedListBytesHex}` and encode it as UTF-8 JSON.
 *     `primaryPublicKeyHex` is the primary's identity public key: it is what
 *     the new device verifies the signed list against and derives the safety
 *     number from;
 *  4. encrypt the payload with the ratchet;
 *  5. send **only the ciphertext** to the relay under the derived link key.
 *
 * The plaintext never leaves this function: it is not returned, not attached to
 * the envelope, and never logged. Errors from session establishment, encryption,
 * or the send propagate unchanged, so a failure sends nothing.
 *
 * @throws if the bundle's identity key differs from the scanned key, if the
 *   bundle is malformed, if `deviceId` is not a non-negative safe integer, if
 *   encryption fails, or if the relay rejects the send. Note that
 *   `establish_session_from_bundle` verifies the signed-prekey/Kyber signatures
 *   against the *bundle's own* identity key, which is self-consistent and so
 *   does not by itself bind the bundle to the scanned identity — step 1 is what
 *   closes that gap.
 */
export async function sendLinkResponse(args: SendLinkResponseArgs): Promise<void> {
    const {
        transport,
        linkKey,
        newDeviceBundle,
        expectedNewDeviceIdentityKey,
        primaryIdentityHandle,
        accountHandle,
        deviceId,
        signedListBytes,
    } = args;

    await ensureWasmInit();

    // 1. The relay's bundle must belong to the identity the QR named. A
    //    substituted bundle rejects here, before any session exists.
    const bundleIdentityKey = wasm.bundle_identity_key_bytes(newDeviceBundle);
    if (!bytesEqual(bundleIdentityKey, expectedNewDeviceIdentityKey)) {
        throw new Error('link response: bundle identity key does not match the scanned key');
    }

    // `setUint32`-style silent wrapping has no equivalent here, but a caller bug
    // must not emit a payload the new device has to reject: the signed list
    // carries the same id, and `packEntries` rejects out-of-range ids.
    if (!Number.isSafeInteger(deviceId) || deviceId < 0 || deviceId > 0xffffffff) {
        throw new Error('link response: device id is out of range');
    }

    // 2. Sender session against the new device's bundle.
    const session = wasm.establish_session_from_bundle(primaryIdentityHandle, newDeviceBundle);

    // 3. The response payload, as UTF-8 JSON.
    const payload = {
        accountHandle,
        deviceId,
        primaryPublicKeyHex: bytesToHex(primaryIdentityHandle.public_bytes()),
        signedListBytesHex: bytesToHex(signedListBytes),
    };
    const plaintext = new TextEncoder().encode(JSON.stringify(payload));

    // 4. Encrypt. Only the ciphertext crosses the wire.
    const envelope = wasm.encrypt_message(session, plaintext);

    // 5. Deliver to the link key the new device is polling.
    await transport.sendEnvelope(linkKey, envelope);
}
