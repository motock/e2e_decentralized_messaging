/**
 * Which of a new device's two key bundles the primary signs into the device list.
 *
 * A device being linked has two receiver sessions: one made for the linking handshake, whose
 * bundle sits on the relay under the link key, and the one it receives all its mail with, whose
 * bundle sits under the device's own recipient id. Senders fan a message out to the bundle in
 * the list, so the list must carry the second. The handshake bundle is only for encrypting the
 * primary's reply.
 */

import { describe, it, expect, vi, beforeEach } from 'vitest';
import type { IdentityHandle } from '../../../core/bindings/wasm/pkg/index.js';
import type { LinkPrimaryTransport } from './link_primary';

const PRIMARY_PUBLIC = new Uint8Array(33).fill(0x05);
const PRIMARY_BUNDLE = new Uint8Array([0xaa, 0xbb, 0xcc]);
const NEW_KEY = new Uint8Array(33).fill(0x11);
const OTHER_KEY = new Uint8Array(33).fill(0x22);
/** base64 of 33 bytes of 0x11: the id the new device publishes its everyday bundle under. */
const NEW_DEVICE_RECIPIENT_ID = 'ERERERERERERERERERERERERERERERERERERERERERER';
const QR_PAYLOAD = '11'.repeat(33);
const LINK_KEY = 'link-key-fixture';
const HANDSHAKE_BUNDLE = new Uint8Array([0xde, 0xad]);
const EVERYDAY_BUNDLE = new Uint8Array([0xbe, 0xef, 0x01]);
const NOT_FOUND_MESSAGE = 'relay error: NotFound';

const mocks = vi.hoisted(() => ({
    sign_device_list: vi.fn(),
    bundle_identity_key_bytes: vi.fn(),
}));

vi.mock('../../../core/bindings/wasm/pkg/index.js', async (importOriginal) => {
    const actual = await importOriginal<
        typeof import('../../../core/bindings/wasm/pkg/index.js')
    >();
    return {
        ...actual,
        sign_device_list: mocks.sign_device_list,
        verify_device_list: vi.fn(),
        derive_link_key: vi.fn(() => LINK_KEY),
        bundle_identity_key_bytes: mocks.bundle_identity_key_bytes,
        derive_safety_number: vi.fn(() => 'safety-number-fixture'),
    };
});

vi.mock('./wasm_init', () => ({
    ensureWasmInit: vi.fn(async () => undefined),
}));

const { buildAndPublishLinkedList } = await import('./link_primary');

const primaryIdentityHandle = {
    public_bytes: () => PRIMARY_PUBLIC,
    private_bytes: () => new Uint8Array([0x01, 0x02]),
} as unknown as IdentityHandle;

/** What the relay holds, by the id each bundle was published under. */
let relayBundles: Map<string, Uint8Array>;
/** The identity key each bundle claims. */
let bundleOwners: Map<Uint8Array, Uint8Array>;

const transport = {
    lookupPrekey: vi.fn(async (id: string) => {
        const bundle = relayBundles.get(id);
        if (!bundle) throw new Error(NOT_FOUND_MESSAGE);
        return bundle;
    }),
    publishDiscovery: vi.fn(async () => undefined),
    lookupDiscovery: vi.fn(async () => null),
};

function link(): ReturnType<typeof buildAndPublishLinkedList> {
    return buildAndPublishLinkedList({
        transport: transport as unknown as LinkPrimaryTransport,
        qrPayload: QR_PAYLOAD,
        primaryIdentityHandle,
        primaryBundleBytes: PRIMARY_BUNDLE,
        currentListBytes: null,
        accountHandle: 'account-handle-fixture',
    });
}

beforeEach(() => {
    vi.clearAllMocks();
    relayBundles = new Map([
        [LINK_KEY, HANDSHAKE_BUNDLE],
        [NEW_DEVICE_RECIPIENT_ID, EVERYDAY_BUNDLE],
    ]);
    bundleOwners = new Map([
        [HANDSHAKE_BUNDLE, NEW_KEY],
        [EVERYDAY_BUNDLE, NEW_KEY],
    ]);
    mocks.bundle_identity_key_bytes.mockImplementation((bundle: Uint8Array) =>
        bundleOwners.get(bundle),
    );
    mocks.sign_device_list.mockReturnValue(new Uint8Array([0x99]));
});

describe('buildAndPublishLinkedList: the bundle listed for the new device', () => {
    it('lists the bundle the new device receives its mail with', async () => {
        const result = await link();

        expect(result.devices![1].bundleBytes).toEqual(EVERYDAY_BUNDLE);
    });

    it('signs the everyday bundle, not the handshake bundle, into the list', async () => {
        await link();

        const packed: Uint8Array = mocks.sign_device_list.mock.calls[0][2];
        expect(Array.from(packed.slice(-EVERYDAY_BUNDLE.length))).toEqual(
            Array.from(EVERYDAY_BUNDLE),
        );
    });

    it("fetches the everyday bundle from under the new device's own recipient id", async () => {
        await link();

        expect(transport.lookupPrekey).toHaveBeenCalledWith(NEW_DEVICE_RECIPIENT_ID);
    });

    it('still returns the handshake bundle for encrypting the reply', async () => {
        const result = await link();

        expect(result.newDeviceBundle).toEqual(HANDSHAKE_BUNDLE);
    });

    it('rejects when the new device has no everyday bundle on the relay', async () => {
        relayBundles.delete(NEW_DEVICE_RECIPIENT_ID);

        await expect(link()).rejects.toThrow(NOT_FOUND_MESSAGE);
    });

    it('publishes nothing when the new device has no everyday bundle on the relay', async () => {
        relayBundles.delete(NEW_DEVICE_RECIPIENT_ID);

        await link().catch(() => undefined);

        expect(transport.publishDiscovery).not.toHaveBeenCalled();
    });

    it('rejects an everyday bundle that belongs to a different identity', async () => {
        bundleOwners.set(EVERYDAY_BUNDLE, OTHER_KEY);

        await expect(link()).rejects.toThrow(
            'link request: everyday bundle identity key does not match the scanned key',
        );
    });

    it('signs nothing when the everyday bundle belongs to a different identity', async () => {
        bundleOwners.set(EVERYDAY_BUNDLE, OTHER_KEY);

        await link().catch(() => undefined);

        expect(mocks.sign_device_list).not.toHaveBeenCalled();
    });
});
