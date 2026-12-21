//! Use every configured relay, so no single relay can block delivery.
//!
//! A client is configured with a list of relays (`relay_config`). Sending tries them in order
//! and stops at the first that accepts the envelope: the recipient drains all of its relays, so
//! one accepted copy is enough, and a second copy would only reach it as an undecryptable
//! duplicate. Receiving authenticates for this device's own mailbox on every relay that can be
//! reached, so mail left on any of them is picked up.
//!
//! Relays do not talk to each other. A message is delivered only if the sender and the recipient
//! have at least one relay in common.

use core_crypto::IdentityKeyPair;

use crate::own_mailbox::authenticate_own_mailbox;
use crate::relay_client::{EnvelopeKind, RelayClient, RelayError};
use crate::relay_config::RelayConfig;

/// A relay connection that has proved ownership of this device's mailbox.
pub struct OwnMailbox {
    /// The authenticated connection to pick up from.
    pub client: RelayClient,
    /// The mailbox id the connection is authorised for.
    pub mailbox_id: String,
}

/// Queue `envelope` for `recipient_id` on the first relay in `relays` that accepts it.
///
/// Every failure (unreachable relay, full queue, rejected proof of work, dropped connection)
/// moves on to the next relay. Returns the last relay's error if none accepts, and
/// [`RelayError::Unreachable`] if `relays` is empty. Never reports success unless a relay
/// acknowledged the envelope.
pub async fn send_with_failover(
    relays: &[RelayConfig],
    recipient_id: &str,
    envelope: &[u8],
    kind: Option<EnvelopeKind>,
) -> Result<(), RelayError> {
    let mut last_error = no_relay_configured();
    for relay in relays {
        match send_once(relay, recipient_id, envelope, kind).await {
            Ok(()) => return Ok(()),
            Err(error) => last_error = error,
        }
    }
    Err(last_error)
}

/// Connect to every relay in `relays` and authenticate for this device's own mailbox.
///
/// Relays that cannot be reached or that refuse the authentication are left out. Returns the
/// last error if no relay could be used, and [`RelayError::Unreachable`] if `relays` is empty,
/// so a caller never mistakes "no relay reachable" for "no mail".
pub async fn connect_own_mailboxes(
    relays: &[RelayConfig],
    identity: &IdentityKeyPair,
) -> Result<Vec<OwnMailbox>, RelayError> {
    let mut mailboxes = Vec::new();
    let mut last_error = no_relay_configured();
    for relay in relays {
        match connect_own_mailbox(relay, identity).await {
            Ok(mailbox) => mailboxes.push(mailbox),
            Err(error) => last_error = error,
        }
    }
    if mailboxes.is_empty() {
        return Err(last_error);
    }
    Ok(mailboxes)
}

async fn send_once(
    relay: &RelayConfig,
    recipient_id: &str,
    envelope: &[u8],
    kind: Option<EnvelopeKind>,
) -> Result<(), RelayError> {
    let mut client = RelayClient::connect_config(relay).await?;
    client.send_envelope(recipient_id, envelope, kind).await
}

async fn connect_own_mailbox(
    relay: &RelayConfig,
    identity: &IdentityKeyPair,
) -> Result<OwnMailbox, RelayError> {
    let mut client = RelayClient::connect_config(relay).await?;
    let mailbox_id = authenticate_own_mailbox(&mut client, identity).await?;
    Ok(OwnMailbox { client, mailbox_id })
}

fn no_relay_configured() -> RelayError {
    RelayError::Unreachable("no relay configured".to_string())
}
