// @vitest-environment jsdom
import { getStoragePassword } from '../src/storage_key';

// The panel no longer takes a storage password: it opens the app database with
// the persisted storage key itself. That it uses that key, and not a fixed
// one, is pinned in backup_panel_app_storage.test.tsx
// ("should_fail_the_export_when_the_stored_data_cannot_be_decrypted").

test('different persisted keys produce different derived passwords', () => {
  // Ensure localStorage is clear
  localStorage.removeItem('messaging-storage-key');
  const pwd1 = getStoragePassword();
  // Set a new random key in storage
  const fakeKey = crypto.getRandomValues(new Uint8Array(32));
  localStorage.setItem('messaging-storage-key', btoa(String.fromCharCode(...fakeKey)));
  const pwd2 = getStoragePassword();
  expect(pwd1).not.toBe(pwd2);
});
