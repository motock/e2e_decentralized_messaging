// @vitest-environment node
//
// WB-14: StorageGate can hand back every record it holds, decrypted, and can
// replace everything it holds in one step. Backup export and import are built
// on these two operations.
//
// The gate is real and runs over fake-indexeddb; nothing is mocked.

import { describe, test, expect } from 'vitest';
import { IDBFactory } from 'fake-indexeddb';
import { StorageGate, StorageError, type StoredRecord } from '../src/storage';

const KEY_A = new Uint8Array(32).fill(0x0a);
const KEY_B = new Uint8Array(32).fill(0x0b);

async function openGate(indexedDB: IDBFactory, keyBytes: Uint8Array = KEY_A): Promise<StorageGate> {
    const gate = new StorageGate({ indexedDB, keyBytes });
    await gate.open();
    return gate;
}

const byStoreAndId = (a: StoredRecord, b: StoredRecord) =>
    `${a.store}/${a.id}`.localeCompare(`${b.store}/${b.id}`);

describe('StorageGate.exportAll', () => {
    test('should_return_an_empty_list_for_an_empty_database', async () => {
        const gate = await openGate(new IDBFactory());

        expect(await gate.exportAll()).toEqual([]);
    });

    test('should_return_every_record_of_every_store_decrypted', async () => {
        const gate = await openGate(new IDBFactory());
        await gate.put('identity', 'self', { name: 'me' });
        await gate.put('session', 'peer-1', { counter: 3 });
        await gate.put('prekey', 'pk-1', [1, 2, 3]);
        await gate.put('messages', 'history', ['hello']);

        const records = (await gate.exportAll()).sort(byStoreAndId);

        expect(records).toEqual([
            { store: 'identity', id: 'self', value: { name: 'me' } },
            { store: 'messages', id: 'history', value: ['hello'] },
            { store: 'prekey', id: 'pk-1', value: [1, 2, 3] },
            { store: 'session', id: 'peer-1', value: { counter: 3 } },
        ]);
    });

    test('should_return_both_records_of_one_store', async () => {
        const gate = await openGate(new IDBFactory());
        await gate.put('session', 'peer-1', 1);
        await gate.put('session', 'peer-2', 2);

        const records = (await gate.exportAll()).sort(byStoreAndId);

        expect(records.map((r) => r.id)).toEqual(['peer-1', 'peer-2']);
    });

    test('should_reject_when_the_gate_is_not_opened', async () => {
        const gate = new StorageGate({ indexedDB: new IDBFactory(), keyBytes: KEY_A });

        await expect(gate.exportAll()).rejects.toThrow(new StorageError('not opened'));
    });

    test('should_reject_when_a_record_was_written_under_another_key', async () => {
        const indexedDB = new IDBFactory();
        const writer = await openGate(indexedDB, KEY_A);
        await writer.put('identity', 'self', { name: 'me' });
        const reader = await openGate(indexedDB, KEY_B);

        await expect(reader.exportAll()).rejects.toThrow(new StorageError('decryption failed'));
    });
});

describe('StorageGate.replaceAll', () => {
    test('should_store_every_given_record_readable_with_get', async () => {
        const gate = await openGate(new IDBFactory());

        await gate.replaceAll([
            { store: 'identity', id: 'self', value: { name: 'restored' } },
            { store: 'messages', id: 'history', value: ['hi'] },
        ]);

        expect(await gate.get('identity', 'self')).toEqual({ name: 'restored' });
        expect(await gate.get('messages', 'history')).toEqual(['hi']);
    });

    test('should_remove_records_that_are_not_in_the_replacement', async () => {
        const gate = await openGate(new IDBFactory());
        await gate.put('session', 'old-peer', { counter: 9 });

        await gate.replaceAll([{ store: 'identity', id: 'self', value: 1 }]);

        expect(await gate.get('session', 'old-peer')).toBeNull();
    });

    test('should_empty_every_store_when_given_no_records', async () => {
        const gate = await openGate(new IDBFactory());
        await gate.put('identity', 'self', 1);
        await gate.put('prekey', 'pk-1', 2);

        await gate.replaceAll([]);

        expect(await gate.exportAll()).toEqual([]);
    });

    test('should_encrypt_under_this_gates_key_not_the_key_the_records_came_from', async () => {
        const source = await openGate(new IDBFactory(), KEY_A);
        await source.put('identity', 'self', { name: 'me' });
        const exported = await source.exportAll();
        const targetDb = new IDBFactory();
        const target = await openGate(targetDb, KEY_B);

        await target.replaceAll(exported);

        const reopened = await openGate(targetDb, KEY_B);
        expect(await reopened.get('identity', 'self')).toEqual({ name: 'me' });
    });

    test('should_reject_an_unknown_store_and_leave_existing_records_untouched', async () => {
        const gate = await openGate(new IDBFactory());
        await gate.put('identity', 'self', { name: 'kept' });

        await expect(
            gate.replaceAll([
                { store: 'identity', id: 'self', value: { name: 'new' } },
                { store: 'unknown' as never, id: 'x', value: 1 },
            ]),
        ).rejects.toThrow(new StorageError('invalid store name: unknown'));
        expect(await gate.get('identity', 'self')).toEqual({ name: 'kept' });
    });

    test('should_reject_an_empty_id_and_leave_existing_records_untouched', async () => {
        const gate = await openGate(new IDBFactory());
        await gate.put('identity', 'self', { name: 'kept' });

        await expect(gate.replaceAll([{ store: 'identity', id: '', value: 1 }])).rejects.toThrow(
            new StorageError('invalid id: must be a non-empty string'),
        );
        expect(await gate.get('identity', 'self')).toEqual({ name: 'kept' });
    });

    test('should_reject_a_value_that_cannot_be_serialized_and_leave_existing_records_untouched', async () => {
        const gate = await openGate(new IDBFactory());
        await gate.put('identity', 'self', { name: 'kept' });

        await expect(
            gate.replaceAll([{ store: 'identity', id: 'self', value: undefined }]),
        ).rejects.toThrow(new StorageError('value is not serializable'));
        expect(await gate.get('identity', 'self')).toEqual({ name: 'kept' });
    });

    test('should_reject_when_the_gate_is_not_opened', async () => {
        const gate = new StorageGate({ indexedDB: new IDBFactory(), keyBytes: KEY_A });

        await expect(gate.replaceAll([])).rejects.toThrow(new StorageError('not opened'));
    });
});
