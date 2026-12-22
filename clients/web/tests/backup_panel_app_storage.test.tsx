// @vitest-environment jsdom
//
// WB-14: backup export and import act on the database the app really uses.
//
// Before this, the panel read and wrote a separate database the app never
// touches, so export always failed with "no data to export" and an import
// restored nothing the app could see.
//
// What is real here: the BackupPanel, the StorageGate, and IndexedDB
// (fake-indexeddb). What is mocked: the passphrase encryption in
// `../src/backup` (Argon2id is slow in jsdom) and the per-browser storage key,
// so a test can stand in for "another browser" by switching the key.

import '@testing-library/jest-dom';
import { vi, describe, test, expect, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent, waitFor, act, cleanup } from '@testing-library/react';
import { IDBFactory } from 'fake-indexeddb';

const h = vi.hoisted(() => ({
    storageKey: new Uint8Array(32).fill(0x0a),
    exportBackup: vi.fn(),
    importBackup: vi.fn(),
}));

vi.mock('../src/storage_key', () => ({
    getStorageKey: () => h.storageKey,
    getStoragePassword: () => 'unused',
}));

vi.mock('../src/backup', () => {
    class BackupError extends Error {
        constructor(public kind: string) {
            super(kind === 'DecryptionFailed' ? 'backup could not be opened — check your passphrase' : kind);
            this.name = 'BackupError';
        }
    }
    return {
        exportBackup: h.exportBackup,
        importBackup: h.importBackup,
        BackupError,
        BackupErrorKind: { Tampered: 'Tampered', DecryptionFailed: 'DecryptionFailed', Empty: 'Empty' },
    };
});

import { BackupPanel } from '../src/BackupPanel';
import { BackupError, BackupErrorKind } from '../src/backup';
import { StorageGate } from '../src/storage';

const KEY_A = new Uint8Array(32).fill(0x0a);
const KEY_B = new Uint8Array(32).fill(0x0b);

/** A gate on the same database the panel opens, under the current key. */
async function appGate(): Promise<StorageGate> {
    const gate = new StorageGate({ indexedDB: globalThis.indexedDB, keyBytes: h.storageKey });
    await gate.open();
    return gate;
}

/** One backup record, in the `{s, k, v}` JSON form the panel writes. */
const record = (s: string, k: string, v: unknown): Uint8Array =>
    new TextEncoder().encode(JSON.stringify({ s, k, v }));

const decode = (bytes: Uint8Array) => JSON.parse(new TextDecoder().decode(bytes));

async function clickExport(): Promise<void> {
    fireEvent.change(screen.getByPlaceholderText('Passphrase'), { target: { value: 'pass' } });
    await act(async () => {
        fireEvent.click(screen.getByText('Export Backup'));
    });
}

async function clickImport(): Promise<void> {
    fireEvent.change(screen.getByPlaceholderText('Passphrase'), { target: { value: 'pass' } });
    const fileInput = screen.getByLabelText(/backup file/i) as HTMLInputElement;
    const file = new File([new Uint8Array([1, 2, 3])], 'backup.ecb');
    Object.defineProperty(fileInput, 'files', { value: [file], configurable: true });
    await act(async () => {
        fireEvent.click(screen.getByText('Import Backup'));
    });
}

let confirmSpy: ReturnType<typeof vi.spyOn>;

beforeEach(() => {
    (globalThis as any).indexedDB = new IDBFactory();
    h.storageKey = KEY_A;
    h.exportBackup.mockReset();
    h.importBackup.mockReset();
    h.exportBackup.mockResolvedValue(new Uint8Array([9, 9, 9]));
    (globalThis as any).URL.createObjectURL = vi.fn(() => 'blob:mock://backup');
    (globalThis as any).URL.revokeObjectURL = vi.fn();
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {});
    confirmSpy = vi.spyOn(window, 'confirm').mockReturnValue(true);
});

afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
});

describe('BackupPanel export reads the app database', () => {
    test('should_export_the_records_the_app_stored_decrypted_with_their_store_and_id', async () => {
        const gate = await appGate();
        await gate.put('identity', 'self', { name: 'me' });
        await gate.put('messages', 'history', ['hello']);
        render(<BackupPanel />);

        await clickExport();

        await waitFor(() => expect(screen.getByText('Backup downloaded successfully.')).toBeInTheDocument());
        const exported = (h.exportBackup.mock.calls[0][1] as Uint8Array[]).map(decode);
        expect(exported).toEqual([
            { s: 'identity', k: 'self', v: { name: 'me' } },
            { s: 'messages', k: 'history', v: ['hello'] },
        ]);
    });

    test('should_pass_the_typed_passphrase_to_the_backup_encryption', async () => {
        const gate = await appGate();
        await gate.put('identity', 'self', 1);
        render(<BackupPanel />);

        await clickExport();

        await waitFor(() => expect(h.exportBackup).toHaveBeenCalledTimes(1));
        expect(h.exportBackup.mock.calls[0][0]).toBe('pass');
    });

    test('should_refuse_to_export_an_empty_database', async () => {
        render(<BackupPanel />);

        await clickExport();

        await waitFor(() =>
            expect(screen.getByText('Backup failed: no data to export')).toBeInTheDocument(),
        );
        expect(h.exportBackup).not.toHaveBeenCalled();
    });

    test('should_fail_the_export_when_the_stored_data_cannot_be_decrypted', async () => {
        const gate = await appGate();
        await gate.put('identity', 'self', 1);
        h.storageKey = KEY_B;
        render(<BackupPanel />);

        await clickExport();

        await waitFor(() =>
            expect(screen.getByText('Backup failed: decryption failed')).toBeInTheDocument(),
        );
        expect(h.exportBackup).not.toHaveBeenCalled();
    });
});

describe('BackupPanel import replaces the app database', () => {
    test('should_restore_the_backup_records_where_the_app_reads_them', async () => {
        h.importBackup.mockResolvedValue([
            record('identity', 'self', { name: 'restored' }),
            record('session', 'peer-1', { counter: 4 }),
        ]);
        render(<BackupPanel />);

        await clickImport();

        await waitFor(() => expect(screen.getByText('Backup restored successfully.')).toBeInTheDocument());
        const gate = await appGate();
        expect(await gate.get('identity', 'self')).toEqual({ name: 'restored' });
        expect(await gate.get('session', 'peer-1')).toEqual({ counter: 4 });
    });

    test('should_remove_records_that_are_not_in_the_backup', async () => {
        const before = await appGate();
        await before.put('session', 'old-peer', { counter: 1 });
        h.importBackup.mockResolvedValue([record('identity', 'self', 1)]);
        render(<BackupPanel />);

        await clickImport();

        await waitFor(() => expect(screen.getByText('Backup restored successfully.')).toBeInTheDocument());
        expect(await (await appGate()).get('session', 'old-peer')).toBeNull();
    });

    test('should_restore_a_backup_exported_under_another_browsers_storage_key', async () => {
        const source = await appGate();
        await source.put('identity', 'self', { name: 'me' });
        const view = render(<BackupPanel />);
        await clickExport();
        await waitFor(() => expect(h.exportBackup).toHaveBeenCalledTimes(1));
        h.importBackup.mockResolvedValue(h.exportBackup.mock.calls[0][1]);
        view.unmount();

        // Another browser: an empty database and a different storage key.
        (globalThis as any).indexedDB = new IDBFactory();
        h.storageKey = KEY_B;
        render(<BackupPanel />);
        await clickImport();

        await waitFor(() => expect(screen.getByText('Backup restored successfully.')).toBeInTheDocument());
        expect(await (await appGate()).get('identity', 'self')).toEqual({ name: 'me' });
    });

    test('should_tell_the_caller_once_after_a_restore', async () => {
        const onRestored = vi.fn();
        h.importBackup.mockResolvedValue([record('identity', 'self', 1)]);
        render(<BackupPanel onRestored={onRestored} />);

        await clickImport();

        await waitFor(() => expect(onRestored).toHaveBeenCalledTimes(1));
    });

    test('should_ask_before_overwriting_and_write_nothing_when_declined', async () => {
        confirmSpy.mockReturnValue(false);
        const onRestored = vi.fn();
        const before = await appGate();
        await before.put('identity', 'self', { name: 'kept' });
        h.importBackup.mockResolvedValue([record('identity', 'self', { name: 'new' })]);
        render(<BackupPanel onRestored={onRestored} />);

        await clickImport();

        await waitFor(() => expect(screen.getByText('Import cancelled.')).toBeInTheDocument());
        expect(confirmSpy).toHaveBeenCalledTimes(1);
        expect(await (await appGate()).get('identity', 'self')).toEqual({ name: 'kept' });
        expect(onRestored).not.toHaveBeenCalled();
    });

    test('should_not_ask_for_confirmation_when_the_backup_cannot_be_opened', async () => {
        h.importBackup.mockRejectedValue(new BackupError(BackupErrorKind.DecryptionFailed));
        render(<BackupPanel />);

        await clickImport();

        await waitFor(() => expect(screen.getByText(/could not be opened/i)).toBeInTheDocument());
        expect(confirmSpy).not.toHaveBeenCalled();
    });
});

describe('BackupPanel import rejects a bad backup and keeps existing data', () => {
    async function importRejected(records: Uint8Array[], message: string): Promise<void> {
        const onRestored = vi.fn();
        const before = await appGate();
        await before.put('identity', 'self', { name: 'kept' });
        h.importBackup.mockResolvedValue(records);
        render(<BackupPanel onRestored={onRestored} />);

        await clickImport();

        await waitFor(() => expect(screen.getByText(message)).toBeInTheDocument());
        expect(await (await appGate()).get('identity', 'self')).toEqual({ name: 'kept' });
        expect(confirmSpy).not.toHaveBeenCalled();
        expect(onRestored).not.toHaveBeenCalled();
    }

    test('should_reject_a_record_that_is_not_json', async () => {
        await importRejected(
            [record('identity', 'self', 1), new TextEncoder().encode('not json')],
            'Import failed: invalid record format',
        );
    });

    test('should_reject_a_record_naming_an_unknown_store', async () => {
        await importRejected(
            [record('identity', 'self', 1), record('kv', 'x', 1)],
            'Import failed: invalid record format',
        );
    });

    test('should_reject_a_record_with_an_empty_id', async () => {
        await importRejected(
            [record('identity', 'self', 1), record('session', '', 1)],
            'Import failed: invalid record format',
        );
    });

    test('should_reject_a_record_with_no_value', async () => {
        await importRejected(
            [record('identity', 'self', 1), new TextEncoder().encode('{"s":"session","k":"peer-1"}')],
            'Import failed: invalid record format',
        );
    });

    test('should_reject_a_record_in_the_old_key_and_bytes_form', async () => {
        await importRejected(
            [new TextEncoder().encode('{"k":"identity","v":[1,2,3]}')],
            'Import failed: invalid record format',
        );
    });

    test('should_reject_a_backup_that_holds_no_identity', async () => {
        await importRejected(
            [record('messages', 'history', ['hello'])],
            'Import failed: backup holds no identity',
        );
    });
});
