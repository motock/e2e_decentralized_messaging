//! Sealed per-device fan-out encrypt.
//!
//! Declared as a child module of `fanout` so it can read the private `sender_sessions` map.
//! Each envelope is the ratchet output sealed to the device's identity key
//! (`DoubleRatchetSession::encrypt_sealed`), so the sender identity hash is not visible in it.

use super::*;
use crypto::SealedSessionError;

impl FanoutSession {
    /// Like [`encrypt_to_all`](Self::encrypt_to_all), but each envelope is sealed to its
    /// device's identity key, so the sender identity hash is not visible in any output.
    ///
    /// # Errors
    ///
    /// Returns [`FanoutError::Encrypt`] on a ratchet failure and [`FanoutError::Seal`] when a
    /// device's sealed envelope cannot be built. Like `encrypt_to_all`, the fan-out is not
    /// transactional across devices.
    pub fn encrypt_to_all_sealed(
        &mut self,
        plaintext: &[u8],
    ) -> Result<Vec<Ciphertext>, FanoutError> {
        let mut out = Vec::with_capacity(self.sender_sessions.len());
        // Snapshot the device ids so we don't borrow `self.sender_sessions` mutably
        // while iterating it.
        let device_ids: Vec<DeviceId> = self.sender_sessions.keys().copied().collect();
        for device_id in device_ids {
            let session = self
                .sender_sessions
                .get_mut(&device_id)
                .expect("device id came from sender_sessions.keys()");
            let envelope = block_on(session.encrypt_sealed(plaintext))
                .map_err(|e| sealed_error_to_fanout(device_id, e))?;
            out.push(Ciphertext {
                device: device_id,
                envelope,
            });
        }
        Ok(out)
    }
}

fn sealed_error_to_fanout(device_id: DeviceId, error: SealedSessionError) -> FanoutError {
    match error {
        SealedSessionError::Session(e) => FanoutError::Encrypt(device_id, e),
        SealedSessionError::Seal(_) | SealedSessionError::NoRemoteIdentity => {
            FanoutError::Seal(device_id)
        }
    }
}
