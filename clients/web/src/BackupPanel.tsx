/**
 * BackupPanel — UI for encrypted backup export (download) and import (upload).
 *
 * Export: reads and decrypts every record the app keeps in its encrypted
 * database (identity, sessions, prekeys, messages), encrypts them under a
 * user-supplied passphrase using the backup format (src/backup.ts), and
 * triggers a browser file download. The records are decrypted first because
 * the database key never leaves this browser: a backup still sealed under it
 * could not be opened anywhere else.
 *
 * Import: reads a user-selected file, decrypts it under the passphrase, asks
 * for confirmation, and replaces the database contents, re-encrypted under
 * this browser's own database key. Import is atomic — on any failure
 * (corrupted file, wrong passphrase, malformed record, no identity) nothing
 * is written and existing state is preserved. The caller is told when a
 * restore lands (`onRestored`) so it can reload: the running app still holds
 * the identity it started with.
 *
 * Security notes:
 *  - The passphrase is never logged or persisted beyond the input field's
 *    React state lifetime.
 *  - Error messages are non-leaky (no plaintext/ciphertext/key terminology).
 *  - Import validates the entire blob before writing anything to storage.
 */

import React, { useRef, useState } from 'react';
import { StorageGate, type StoredRecord, type StoreName } from './storage';
import { getStorageKey } from './storage_key';
import {
    exportBackup,
    importBackup,
    BackupError,
    BackupErrorKind,
} from './backup';
import './BackupPanel.css';

const BACKUP_STORES: readonly StoreName[] = ['identity', 'session', 'prekey', 'messages'];

const IMPORT_CONFIRMATION =
    "Importing replaces this browser's identity, sessions and messages with the backup's. This cannot be undone. Continue?";

/** Open the database the app itself reads and writes. */
async function openAppStorage(): Promise<StorageGate> {
    const gate = new StorageGate({ indexedDB: globalThis.indexedDB, keyBytes: getStorageKey() });
    await gate.open();
    return gate;
}

/** Serialize each stored record as a JSON `{s, k, v}` object in bytes. */
function encodeRecords(records: StoredRecord[]): Uint8Array[] {
    return records.map((record) =>
        new TextEncoder().encode(JSON.stringify({ s: record.store, k: record.id, v: record.value })),
    );
}

/**
 * Parse every backup record before anything is written. One record that does
 * not parse, or a backup with no identity, rejects the whole import.
 */
function decodeRecords(records: Uint8Array[]): StoredRecord[] {
    const decoded: StoredRecord[] = [];
    for (const record of records) {
        let obj: { s?: unknown; k?: unknown; v?: unknown } | null;
        try {
            obj = JSON.parse(new TextDecoder().decode(record));
        } catch {
            throw new Error('invalid record format');
        }
        if (
            obj === null ||
            typeof obj !== 'object' ||
            typeof obj.s !== 'string' ||
            !BACKUP_STORES.includes(obj.s as StoreName) ||
            typeof obj.k !== 'string' ||
            obj.k === '' ||
            obj.v === undefined
        ) {
            throw new Error('invalid record format');
        }
        decoded.push({ store: obj.s as StoreName, id: obj.k, value: obj.v });
    }
    if (!decoded.some((record) => record.store === 'identity')) {
        throw new Error('backup holds no identity');
    }
    return decoded;
}

/** Trigger a browser file download for the given blob bytes. */
function downloadBackup(bytes: Uint8Array, filename: string): void {
    const blob = new Blob([bytes as BlobPart], { type: 'application/octet-stream' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
}

/** Read a File as Uint8Array. */
function readFileAsBytes(file: File): Promise<Uint8Array> {
    return new Promise<Uint8Array>((resolve, reject) => {
        const reader = new FileReader();
        reader.onerror = () => reject(reader.error || new Error('file read failed'));
        reader.onload = () => {
            const result = reader.result;
            if (result instanceof ArrayBuffer) {
                resolve(new Uint8Array(result));
            } else {
                reject(new Error('unexpected file read result'));
            }
        };
        reader.readAsArrayBuffer(file);
    });
}

export interface BackupPanelProps {
    /**
     * Called once after an import has replaced the stored data. The running
     * app still holds the previous identity, so the caller should reload.
     */
    onRestored?: () => void;
}

export const BackupPanel: React.FC<BackupPanelProps> = ({ onRestored }) => {
    const [passphrase, setPassphrase] = useState('');
    const [status, setStatus] = useState('');
    const [busy, setBusy] = useState(false);
    const fileInputRef = useRef<HTMLInputElement>(null);

    const handleExport = async () => {
        if (!passphrase) {
            setStatus('Please enter a backup passphrase.');
            return;
        }
        setBusy(true);
        setStatus('Preparing backup…');
        try {
            const storage = await openAppStorage();
            const stored = await storage.exportAll();
            if (stored.length === 0) throw new Error('no data to export');
            const blob = await exportBackup(passphrase, encodeRecords(stored));
            const date = new Date().toISOString().slice(0, 10);
            downloadBackup(blob, `encrypted-backup-${date}.ecb`);
            setStatus('Backup downloaded successfully.');
        } catch (e) {
            if (e instanceof BackupError) {
                setStatus(e.message);
            } else {
                setStatus('Backup failed: ' + (e as Error).message);
            }
        } finally {
            setBusy(false);
        }
    };

    const handleImport = async () => {
        const fileInput = fileInputRef.current;
        if (!fileInput || !fileInput.files || fileInput.files.length === 0) {
            setStatus('Please select a backup file.');
            return;
        }
        if (!passphrase) {
            setStatus('Please enter a backup passphrase.');
            return;
        }
        setBusy(true);
        setStatus('Reading backup file…');
        try {
            const file = fileInput.files[0];
            const bytes = await readFileAsBytes(file);

            // Decrypt and validate the entire backup BEFORE touching storage.
            // importBackup is atomic — it either returns all records or throws.
            const records = decodeRecords(await importBackup(passphrase, bytes));

            // Asked only once the backup is known to be usable, and before
            // anything is overwritten.
            if (!window.confirm(IMPORT_CONFIRMATION)) {
                setStatus('Import cancelled.');
                return;
            }

            setStatus('Restoring into local storage…');
            const storage = await openAppStorage();
            await storage.replaceAll(records);
            setStatus('Backup restored successfully.');
            onRestored?.();
        } catch (e) {
            if (e instanceof BackupError) {
                setStatus(e.message);
            } else {
                setStatus('Import failed: ' + (e as Error).message);
            }
        } finally {
            setBusy(false);
        }
    };

    return (
        <div className="backup-panel">
            <div className="backup-field">
                <label>
                    Backup passphrase:{' '}
                    <input
                        type="password"
                        value={passphrase}
                        onChange={e => setPassphrase(e.target.value)}
                        placeholder="Passphrase"
                        disabled={busy}
                        autoComplete="off"
                    />
                </label>
            </div>
            <div className="backup-actions">
                <button onClick={handleExport} disabled={busy}>
                    Export Backup
                </button>
                <input
                    ref={fileInputRef}
                    type="file"
                    accept=".ecb,application/octet-stream"
                    disabled={busy}
                    aria-label="Backup file"
                    className="backup-file-input"
                />
                <button onClick={handleImport} disabled={busy}>
                    Import Backup
                </button>
            </div>
            {status && <p className="backup-status">{status}</p>}
        </div>
    );
};