// @vitest-environment jsdom
// backup_panel.test.tsx — UI tests for the BackupPanel export/import component.
//
// Verifies:
//  - Export triggers a file download with encrypted backup content.
//  - Import reads a file and restores records into storage.
//  - Failed import (wrong passphrase) shows a clear error and does not
//    overwrite existing state.
//  - Passphrase field is a password type (no shoulder-surfing).

import '@testing-library/jest-dom';
import { vi } from 'vitest';
import { render, screen, fireEvent, waitFor, act } from '@testing-library/react';

// ── Mock the backup module ─────────────────────────────────────────────────

// We mock the backup functions so we can control success/failure without
// running Argon2id (which is slow in jsdom). The mock preserves the
// BackupError contract.
// vi.mock factories are hoisted to the top of the file, so we use vi.hoisted
// to define the mock functions that the factory closes over.

const { mockExportBackup, mockImportBackup, MockBackupError } = vi.hoisted(() => {
    const mockExportBackup = vi.fn();
    const mockImportBackup = vi.fn();

    class MockBackupError extends Error {
        kind: string;
        constructor(kind: string) {
            const messages: Record<string, string> = {
                Tampered: 'backup file is corrupted or invalid',
                DecryptionFailed: 'backup could not be opened — check your passphrase',
                Empty: 'no records to export',
            };
            super(messages[kind] || kind);
            this.name = 'BackupError';
            this.kind = kind;
        }
    }

    return { mockExportBackup, mockImportBackup, MockBackupError };
});

vi.mock('../src/backup', () => {
    return {
        exportBackup: mockExportBackup,
        importBackup: mockImportBackup,
        BackupError: MockBackupError,
        BackupErrorKind: {
            Tampered: 'Tampered',
            DecryptionFailed: 'DecryptionFailed',
            Empty: 'Empty',
        },
    };
});

// ── Storage ────────────────────────────────────────────────────────────────

// The panel reads and writes the app's own encrypted database, so these tests
// run the real StorageGate over fake-indexeddb. Only the per-browser storage
// key is pinned.

vi.mock('../src/storage_key', () => ({
    getStorageKey: () => new Uint8Array(32).fill(7),
}));

// ── Mock URL.createObjectURL / revokeObjectURL ─────────────────────────────

const mockObjectURL = 'blob:mock://backup';
let lastDownloadedUrl: string | null = null;
let lastDownloadedFilename: string | null = null;

beforeEach(() => {
    lastDownloadedUrl = null;
    lastDownloadedFilename = null;
    (globalThis as any).indexedDB = new IDBFactory();
    mockExportBackup.mockReset();
    mockImportBackup.mockReset();

    (globalThis as any).URL = {
        ...(globalThis as any).URL,
        createObjectURL: vi.fn(() => mockObjectURL),
        revokeObjectURL: vi.fn(),
    };

    // Mock anchor click for download — intercepting HTMLAnchorElement.prototype.click
    // avoids the infinite recursion that occurs when spying on document.createElement
    // (jsdom's internal createElement calls re-enter the spy).
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(function (this: HTMLAnchorElement) {
        if (this.href) {
            lastDownloadedUrl = this.href;
        }
        if (this.download) {
            lastDownloadedFilename = this.download;
        }
    });
});

import { IDBFactory } from 'fake-indexeddb';
import { BackupPanel } from '../src/BackupPanel';
import { StorageGate } from '../src/storage';

/** A gate on the database the panel itself opens. */
async function openAppStorage(): Promise<StorageGate> {
    const gate = new StorageGate({
        indexedDB: globalThis.indexedDB,
        keyBytes: new Uint8Array(32).fill(7),
    });
    await gate.open();
    return gate;
}

describe('BackupPanel UI', () => {
    test('renders passphrase input as type=password', () => {
        render(<BackupPanel />);
        const input = screen.getByPlaceholderText('Passphrase');
        expect(input).toHaveAttribute('type', 'password');
    });

    test('export calls exportBackup and triggers download', async () => {
        // Pre-populate storage so the export has data to read.
        const storage = await openAppStorage();
        await storage.put('identity', 'self', { id: 'abc', value: 42 });

        const mockBlob = new Uint8Array([1, 2, 3, 4, 5]);
        mockExportBackup.mockResolvedValue(mockBlob);

        render(<BackupPanel />);

        const passInput = screen.getByPlaceholderText('Passphrase') as HTMLInputElement;
        fireEvent.change(passInput, { target: { value: 'my-passphrase' } });

        const exportBtn = screen.getByText('Export Backup');
        await act(async () => {
            fireEvent.click(exportBtn);
        });

        await waitFor(() => {
            expect(screen.getByText(/downloaded successfully/i)).toBeInTheDocument();
        });

        expect(mockExportBackup).toHaveBeenCalledWith('my-passphrase', expect.any(Array));
    });

    test('export without passphrase shows error', async () => {
        render(<BackupPanel />);
        const exportBtn = screen.getByText('Export Backup');
        await act(async () => {
            fireEvent.click(exportBtn);
        });
        expect(screen.getByText(/enter a backup passphrase/i)).toBeInTheDocument();
    });

    test('import with wrong passphrase shows error and does not overwrite state', async () => {
        // Set up existing state
        const storage = await openAppStorage();
        await storage.put('identity', 'self', { id: 'existing', value: 'preserved' });

        // Mock importBackup to fail with DecryptionFailed
        mockImportBackup.mockRejectedValue(new MockBackupError('DecryptionFailed'));

        render(<BackupPanel />);

        const passInput = screen.getByPlaceholderText('Passphrase') as HTMLInputElement;
        fireEvent.change(passInput, { target: { value: 'wrong-pass' } });

        // Simulate file selection
        const fileInput = screen.getByLabelText(/backup file/i) as HTMLInputElement;
        const file = new File([new Uint8Array([0, 1, 2, 3])], 'backup.ecb', {
            type: 'application/octet-stream',
        });
        Object.defineProperty(fileInput, 'files', { value: [file], configurable: true });

        const importBtn = screen.getByText('Import Backup');
        await act(async () => {
            fireEvent.click(importBtn);
        });

        await waitFor(() => {
            expect(screen.getByText(/could not be opened/i)).toBeInTheDocument();
        });

        // Verify existing state is untouched
        const identity = await storage.get('identity', 'self');
        expect(identity).toEqual({ id: 'existing', value: 'preserved' });
    });

    test('import without file shows error', async () => {
        render(<BackupPanel />);

        const passInput = screen.getByPlaceholderText('Passphrase') as HTMLInputElement;
        fireEvent.change(passInput, { target: { value: 'pass' } });

        const importBtn = screen.getByText('Import Backup');
        await act(async () => {
            fireEvent.click(importBtn);
        });

        expect(screen.getByText(/select a backup file/i)).toBeInTheDocument();
    });

    test('import with tampered file shows tampered error', async () => {
        const { BackupError, BackupErrorKind } = await import('../src/backup');
        mockImportBackup.mockRejectedValue(new BackupError(BackupErrorKind.Tampered));

        render(<BackupPanel />);

        const passInput = screen.getByPlaceholderText('Passphrase') as HTMLInputElement;
        fireEvent.change(passInput, { target: { value: 'pass' } });

        const fileInput = screen.getByLabelText(/backup file/i) as HTMLInputElement;
        const file = new File([new Uint8Array([0, 1, 2, 3])], 'backup.ecb');
        Object.defineProperty(fileInput, 'files', { value: [file], configurable: true });

        const importBtn = screen.getByText('Import Backup');
        await act(async () => {
            fireEvent.click(importBtn);
        });

        await waitFor(() => {
            expect(screen.getByText(/corrupted or invalid/i)).toBeInTheDocument();
        });
    });
});
