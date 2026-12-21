//! WebSocket bridge for browser clients.
//!
//! Browsers cannot open raw TCP/QUIC sockets or run the Kademlia DHT / Circuit Relay v2
//! libp2p stack the native clients use (`core/transport/src/{dht.rs, online.rs}`). This
//! module adds a **parallel** WebSocket listener to the self-hostable relay that shares
//! its existing proof-of-work / rate-limit gates (`pow`, `ratelimit`) and uses
//! `store::Mailbox` for store-and-forward envelope handling (`store::RelayStore` for
//! prekey bundles, which are last-write-wins by design).
//!
//! ## Design decision (solution-architect sign-off)
//!
//! The WS listener is a **parallel ingress path**, not a replacement for the libp2p
//! transport. Both paths share the same `pow::verify` and `ratelimit::RateLimiter`
//! gates — the WS path does **not** create a second, weaker ingress. A browser client
//! must solve the same PoW challenge and is subject to the same per-identity rate limit
//! before any store/pickup operation is accepted. Envelopes are queued in
//! `store::Mailbox` (FIFO per recipient); prekey bundles stay in `store::RelayStore`.
//!
//! ## Wire protocol
//!
//! All messages are JSON text frames. Each request is a JSON object with a `op` field:
//!
//! - `{"op":"publish_prekey","recipient_id":"...","bundle":"<base64>","challenge_id":"<hex>","pow_solution":"<base64>"}`
//!   → `{"ok":true}` or `{"ok":false,"error":"..."}`
//! - `{"op":"lookup_prekey","recipient_id":"..."}`
//!   → `{"ok":true,"bundle":"<base64>"}` or `{"ok":false,"error":"NotFound"}`
//! - `{"op":"send_envelope","recipient_id":"...","envelope":"<base64>","kind":"direct|group","challenge_id":"<hex>","pow_solution":"<base64>"}`
//!   → `{"ok":true}` or `{"ok":false,"error":"..."}`. Envelopes are queued FIFO per
//!   recipient, up to a per-recipient cap; when the cap is reached the send is rejected
//!   with `{"ok":false,"error":"QueueFull"}` and queued envelopes are never dropped to
//!   make room. `kind` is an OPTIONAL out-of-band envelope-kind routing tag
//!   (`"direct"` for 1:1 session envelopes, `"group"` for group sender-key
//!   envelopes). It is NON-CONTENT routing metadata: it travels as a sibling JSON
//!   field of the op — **never inside the ciphertext** — and the relay neither reads
//!   nor needs to read it; it is stored and echoed verbatim. The tag is
//!   ALLOW-LISTED: only `"direct"`, `"group"`, or an absent field is accepted —
//!   any other value is rejected with `{"ok":false,"error":"InvalidKind"}` and the
//!   envelope is NOT queued (the check is the FIRST gate of the send arm, before
//!   the rate limiter and PoW verifier, so an invalid kind consumes no challenge
//!   and burns no PoW-verification CPU). An absent kind is stored as absent, and
//!   the receiving client falls through to its own decrypt (fail closed = not
//!   silently misrouted, not skipped).
//! - `{"op":"pickup_envelope","recipient_id":"...","kind":"direct|group"}`
//!   → `{"ok":true,"envelope":"<base64>","kind":"direct|group"}` or
//!   `{"ok":false,"error":"NotFound|Expired"}`. The `kind` field is present only
//!   when the sender supplied one (it is omitted otherwise). When the request
//!   carries a `kind` filter, only envelopes tagged with that kind — or UNTAGGED
//!   envelopes, which fall through to any polling loop — are delivered; an
//!   envelope tagged with a foreign kind is left queued untouched, so the wrong
//!   loop can never destroy the other loop's mail (the response is
//!   `{"ok":false,"error":"NotFound"}` and the owning loop still receives the
//!   envelope afterwards). Returns and removes the OLDEST acceptable queued
//!   envelope, one per call; `NotFound` when nothing acceptable is queued, and
//!   `Expired` once when only expired envelopes remained (they are
//!   discarded, so the next call reports `NotFound`).
//! - `{"op":"authenticate","recipient_id":"<id>","challenge_id":"<hex>","owner_key":"<base64>","signature":"<base64>"}`
//!   → `{"ok":true}` or `{"ok":false,"error":"Unauthorized|InvalidBase64|RateLimitExceeded|TooManyMailboxes"}`.
//!   Proves the connection holds the owner key for `recipient_id`: `owner_key` is the
//!   33-byte serialized identity key, `signature` the XEdDSA signature over
//!   `b"e2e:relay-auth:v1" || u32_be(len(recipient_id)) || recipient_id || nonce`, and
//!   `challenge_id` a challenge from the `challenge` op (consumed on use). Authorises
//!   that one mailbox for this connection only.
//!
//! The PoW challenge is issued out-of-band: the relay exposes a `challenge` op that
//! returns the challenge wire bytes (see `pow::Challenge::to_wire`). The browser solves
//! it and includes the solution as `pow_solution` (base64 of solution bytes) along
//! with the `challenge_id` (hex of the challenge nonce) in publish/send requests.
//!
//! ## Security
//!
//! - **Fail closed**: any parse error, PoW failure, or rate-limit violation returns an
//!   error response and does NOT perform the requested operation.
//! - **Same gates**: PoW and rate-limit checks are identical to the libp2p path.
//! - **Blind relay**: the relay never decrypts or inspects envelope/prekey contents —
//!   they are opaque base64 blobs at this layer. The optional `kind` field on
//!   `send_envelope`/`pickup_envelope` is non-content routing metadata (a label the
//!   relay stores and echoes verbatim), not a view into the payload: the ciphertext
//!   bytes are passed through untouched, byte for byte.
//! - **Data minimization**: no envelope or bundle contents are logged.
//! - **Owner-only ops**: `pickup_envelope`, `publish_prekey` and `publish_discovery` are
//!   refused with `Unauthorized` on any connection that has not authenticated for the
//!   exact recipient id. Enforcement is on by default and has no off switch outside tests.
//! - **Audit logging**: PoW failures and rate-limit violations are logged at WARN level
//!   with the operation and a truncated recipient_id (first 8 chars), never the payload.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use std::time::SystemTime;

use futures::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;
use tokio_tungstenite::tungstenite::protocol::Message;
use tokio_tungstenite::WebSocketStream;
use tracing::{info, warn};

use crate::pow::{self, Challenge, PowError};
use crate::ratelimit::{RateLimitError, RateLimiter};
use crate::store::{
    Mailbox, MailboxError, RelayStore, StoreError, DEFAULT_MAX_ENVELOPES_PER_RECIPIENT,
};

// Discovery blobs live in their own file (`relay/src/discovery.rs`) rather than
// under a `ws/` directory, so the module path is pinned explicitly.
#[path = "discovery.rs"]
mod discovery;

// The `authenticate` op and the owner-only gate (RELAY-AUTH). A child module so
// it reads the private challenge map and stores without widening them.
#[path = "ws_authenticate.rs"]
mod authenticate_op;
#[path = "ws_discovery_freshness.rs"]
mod discovery_freshness;
#[path = "ws_test_listener.rs"]
mod test_listener;
// `WsRelayClient::authenticate` (RELAY-AUTH-4), kept out of this file to stay under the line cap.
#[path = "ws_client_auth.rs"]
mod client_auth;
pub use crate::mailbox_auth::ConnectionAuth;
#[doc(hidden)]
pub use test_listener::start_ws_listener_for_test_with_state;

/// Default TTL for stored prekey bundles (24h).
const DEFAULT_PREKEY_TTL: Duration = Duration::from_secs(86400);
/// Default TTL for stored Sealed Sender envelopes (7 days).
const DEFAULT_ENVELOPE_TTL: Duration = Duration::from_secs(7 * 86400);
/// PoW difficulty for browser-facing requests (20 bits — same as the libp2p path).
const POW_DIFFICULTY: u32 = 20;
/// PoW context string (binds solutions to this relay's WS path).
const POW_CONTEXT: &[u8] = b"ws-relay-v1";
/// Upper bound on how many envelopes one `pickup_envelope` call may scan past
/// (re-queueing foreign-kind envelopes) before reporting `NotFound`. Generous:
/// the per-recipient queue is capped at `DEFAULT_MAX_ENVELOPES_PER_RECIPIENT`.
const MAX_PICKUP_SCAN: usize = 1024;
/// Whether listeners built by this module refuse the owner-only ops
/// (`pickup_envelope`, `publish_prekey`, `publish_discovery`) on a connection
/// that has not authenticated for that mailbox. Copied into
/// [`WsState::enforce_mailbox_auth`] by every constructor; no CLI flag or env
/// var changes it.
const ENFORCE_MAILBOX_AUTH_BY_DEFAULT: bool = true;

/// Shared state for the WS listener: the store, rate limiter, and active PoW challenges.
///
/// `pub` (with `#[doc(hidden)]` test constructors) so integration tests can
/// drive `handle_request` directly against a fault-injected store — the test
/// listener's in-memory store cannot fail.
pub struct WsState {
    store: Mailbox,
    /// Prekey bundles are stored separately from envelopes so lookup_prekey doesn't
    /// collide with pickup_envelope. We use a second RelayStore keyed by a prefix.
    prekeys: RelayStore,
    rate_limiter: Mutex<RateLimiter>,
    /// Currently active PoW challenges, keyed by a challenge ID (the nonce hex).
    challenges: Mutex<std::collections::HashMap<String, Challenge>>,
    /// TTL granted to a stored envelope at BOTH enqueue sites (the send path and
    /// the foreign-kind re-queue). Defaults to [`DEFAULT_ENVELOPE_TTL`]; a test
    /// may shorten it to make expiry behaviour observable over the wire.
    pub envelope_ttl: Duration,
    /// Out-of-band envelope-kind routing tags (GRP-6), keyed by
    /// `(recipient_id, SHA-256 hex of the queued envelope bytes)`.
    ///
    /// The kind is NON-CONTENT routing metadata: it arrives as a sibling JSON field
    /// of `send_envelope` — never inside the ciphertext — and is held here, beside
    /// the mailbox queue, so the blind store-and-forward in `store::Mailbox` stays
    /// byte-for-byte unchanged. Each entry also records the envelope's absolute
    /// expiry (see [`EnvelopeKind`]). An entry is removed when its envelope is
    /// delivered, or pruned once its recorded expiry has passed.
    ///
    /// The recipient is part of the key: with sender-keys fan-out the SAME
    /// ciphertext bytes are queued for every group member (one `send_envelope`
    /// per member, identical `envelope` field by design), so a content-only key
    /// would make every member's row share one tag. The first member's delivery
    /// would then remove the tag the other members' rows still need, leaving
    /// them untagged — and untagged envelopes fall through to ANY polling loop,
    /// so a direct loop could consume (and fail to decrypt) a group message the
    /// relay has already destructively dequeued. Keying by recipient keeps each
    /// member's tag independent.
    pub envelope_kinds: Mutex<std::collections::HashMap<String, EnvelopeKind>>,
    /// When set, the owner-only ops are refused on a connection that has not
    /// authenticated for the exact recipient id (see `ws_authenticate.rs`).
    /// Tests set it; production listeners take [`ENFORCE_MAILBOX_AUTH_BY_DEFAULT`].
    #[doc(hidden)]
    pub enforce_mailbox_auth: bool,
}

/// SHA-256 hex digest of `bytes` — the envelope half of the key under which an
/// envelope's out-of-band kind tag is remembered (see
/// `WsState::envelope_kinds`). The caller prefixes the recipient id; the
/// recipient MUST be part of the key because sender-keys fan-out queues the
/// same ciphertext bytes for every group member.
///
/// `pub` (doc-hidden) for the same reason as `WsState`: tests seed the tag map.
pub fn envelope_kind_key(envelope: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(envelope);
    let digest = hasher.finalize();
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

/// An out-of-band envelope-kind tag together with the absolute instant its
/// envelope expires.
///
/// Recording the expiry at send time (`now + envelope_ttl`) lets the
/// foreign-kind re-queue path preserve the envelope's original lease instead
/// of granting it a fresh TTL on every poll (FIX 2). A refreshed TTL would
/// let an unrequested-kind envelope live forever while the victim's loop
/// keeps polling, and the per-recipient cap would then reject every later
/// send with `QueueFull` — a mailbox wedge.
///
/// The expiry is a full-precision [`SystemTime`], NOT a `Duration` derived
/// from the second-truncated request clock (`now`, ws.rs `handle_request`):
/// the store stamps each row's expiry from full-precision
/// `SystemTime::now()` (see `store::expiry_parts`), so a tag derived from
/// the floored clock would expire up to a second BEFORE its row. Inside
/// that window the tag is pruned while the row is still live, the accept
/// rule treats the un-tagged envelope as a fall-through, and a filtered
/// poll is handed the other loop's mail — the very misdelivery GRP-6
/// exists to prevent. Tag and row must therefore expire like with like.
#[derive(Clone)]
pub struct EnvelopeKind {
    pub kind: String,
    pub expiry: SystemTime,
}

/// The full-precision clock used ONLY for kind-tag expiry bookkeeping.
///
/// Deliberately separate from `handle_request`'s `now` (floored to whole
/// seconds): `now` is also the rate-limiter's and PoW's clock, and changing
/// its precision would silently change those gates' semantics. The store
/// compares row expiries against full-precision `SystemTime::now()`
/// (`store::enqueue`/`dequeue`), so the tag must be measured the same way
/// to guarantee a tag never expires strictly before its row.
fn tag_now() -> SystemTime {
    SystemTime::now()
}

/// Drop `envelope_kinds` entries whose recorded expiry has passed, so the map
/// does not grow without bound (FIX 3): entries were previously removed only
/// on accepted delivery, so an envelope the store discarded as expired left
/// its entry resident forever.
///
/// Pruned opportunistically — before a send inserts an entry, and once per
/// pickup — rather than on a background sweep, so a relay that goes idle can
/// hold a few stale entries until the next send or pickup touches the map.
/// That is acceptable because every entry is only created after its sender
/// solved the proof-of-work challenge, which bounds how fast the map — and
/// the cost of each prune — can grow.
fn prune_expired_kinds(
    kinds: &mut std::collections::HashMap<String, EnvelopeKind>,
    now: SystemTime,
) {
    // Like-with-like: `entry.expiry` is a full-precision SystemTime (see
    // `EnvelopeKind`), so the comparison must be too. A Duration floored to
    // whole seconds would prune tags up to a second before their rows expire.
    kinds.retain(|_, entry| entry.expiry > now);
}

impl WsState {
    /// Test-only constructor: builds the default state (in-memory store,
    /// production envelope TTL) so an integration test can override the
    /// fields it needs (a file-backed `store`, a shortened `envelope_ttl`)
    /// and drive `handle_request` directly. Not part of the wire contract.
    ///
    /// Takes the overridable pieces as arguments so the remaining fields
    /// (prekeys, rate limiter, challenges) can stay private: struct-update
    /// syntax against this constructor would otherwise require every field
    /// to be public. `envelope_ttl` is accepted for call-site symmetry with
    /// `start_ws_listener_for_test_with_ttl` and is IGNORED — the default
    /// TTL stands; a test that needs a different TTL sets the public
    /// `envelope_ttl` field afterwards.
    #[doc(hidden)]
    pub fn new_with(store: Mailbox, rate_limit_per_minute: u32, _envelope_ttl: Duration) -> Self {
        Self::from_stores(rate_limit_per_minute, store, RelayStore::new())
    }

    /// Build the default shared state: in-memory stores, production TTLs.
    ///
    /// A listener built without a configured store path keeps the historical
    /// behaviour — a restart loses state. See [`WsState::open_stores`] for the
    /// durable variant.
    fn new(rate_limit_per_minute: u32) -> Self {
        Self::from_stores(
            rate_limit_per_minute,
            Mailbox::new(DEFAULT_MAX_ENVELOPES_PER_RECIPIENT),
            RelayStore::new(),
        )
    }

    /// Build the shared state, opening the stores once for the whole listener.
    ///
    /// `store_path: None` keeps the historical in-memory behaviour (a restart
    /// loses state). `Some(path)` opts in to on-disk durability: the path is
    /// resolved once, against the process working directory at startup, and
    /// both the envelope mailbox and the prekey store are opened (or created)
    /// from that single location. An unopenable path is an error — the relay
    /// must fail closed rather than silently fall back to memory.
    fn open_stores(
        rate_limit_per_minute: u32,
        store_path: Option<&std::path::Path>,
    ) -> Result<Self, StoreError> {
        let (store, prekeys) = match store_path {
            None => (
                Mailbox::new(DEFAULT_MAX_ENVELOPES_PER_RECIPIENT),
                RelayStore::new(),
            ),
            Some(path) => {
                let resolved = crate::resolve_store_path(path)?;
                (
                    Mailbox::open(&resolved, DEFAULT_MAX_ENVELOPES_PER_RECIPIENT)?,
                    RelayStore::open(&resolved)?,
                )
            }
        };
        Ok(Self::from_stores(rate_limit_per_minute, store, prekeys))
    }

    /// Build the shared state from already-opened store handles (see
    /// [`serve_listener_with_stores`]).
    fn from_stores(rate_limit_per_minute: u32, store: Mailbox, prekeys: RelayStore) -> Self {
        Self {
            store,
            prekeys,
            rate_limiter: Mutex::new(RateLimiter::per_identity(rate_limit_per_minute)),
            challenges: Mutex::new(std::collections::HashMap::new()),
            envelope_kinds: Mutex::new(std::collections::HashMap::new()),
            envelope_ttl: DEFAULT_ENVELOPE_TTL,
            enforce_mailbox_auth: ENFORCE_MAILBOX_AUTH_BY_DEFAULT,
        }
    }
}

/// Request frame: all operations share this envelope.
#[derive(Debug, Deserialize)]
#[serde(tag = "op")]
pub enum WsRequest {
    #[serde(rename = "challenge")]
    Challenge { recipient_id: String },
    #[serde(rename = "authenticate")]
    Authenticate {
        recipient_id: String,
        challenge_id: String, // hex of challenge nonce
        owner_key: String,    // base64 of the 33-byte serialized identity key
        signature: String,    // base64 of the XEdDSA signature
    },
    #[serde(rename = "publish_prekey")]
    PublishPrekey {
        recipient_id: String,
        bundle: String,       // base64
        challenge_id: String, // hex of challenge nonce
        pow_solution: String, // base64 of solution bytes
    },
    #[serde(rename = "lookup_prekey")]
    LookupPrekey { recipient_id: String },
    #[serde(rename = "publish_discovery")]
    PublishDiscovery {
        recipient_id: String,
        discovery: String,    // base64, opaque end-to-end-encrypted blob
        challenge_id: String, // hex of challenge nonce
        pow_solution: String, // base64 of solution bytes
    },
    #[serde(rename = "lookup_discovery")]
    LookupDiscovery { recipient_id: String },
    #[serde(rename = "send_envelope")]
    SendEnvelope {
        recipient_id: String,
        envelope: String, // base64
        /// Out-of-band envelope-kind routing tag (e.g. "direct" | "group").
        ///
        /// This is NON-CONTENT routing metadata: it travels as a sibling JSON field
        /// of `send_envelope`, never inside the ciphertext, and the relay never
        /// inspects (or needs to inspect) the envelope bytes themselves. A missing
        /// or unknown kind is stored as `None` and passed through verbatim — the
        /// receiving loop decides what to do with it (fall through to its decrypt).
        kind: Option<String>,
        challenge_id: String, // hex of challenge nonce
        pow_solution: String, // base64 of solution bytes
    },
    #[serde(rename = "pickup_envelope")]
    PickupEnvelope {
        recipient_id: String,
        /// Optional out-of-band kind filter (see `SendEnvelope::kind`). When
        /// present, only envelopes tagged with this kind — or untagged
        /// envelopes, which fall through to any loop — are delivered; a
        /// foreign-kind envelope stays queued so the wrong loop cannot destroy
        /// it. Absent = deliver the oldest live envelope regardless of tag.
        kind: Option<String>,
    },
}

/// Response frame: success or error.
#[derive(Debug, Serialize)]
#[serde(untagged)]
/// A wire response frame. Public so tests can assert on the exact error body
/// of the re-queue error helper (`mailbox_requeue_error_response`).
pub enum WsResponse {
    Ok {
        ok: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        bundle: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        envelope: Option<String>,
        /// Out-of-band kind tag echoed back with `pickup_envelope` (see
        /// `WsRequest::SendEnvelope::kind`). `None` when the sender sent no kind.
        #[serde(skip_serializing_if = "Option::is_none")]
        kind: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        challenge: Option<String>, // base64 of Challenge::to_wire()
        #[serde(skip_serializing_if = "Option::is_none")]
        challenge_id: Option<String>,
    },
    Err {
        ok: bool,
        error: String,
    },
}

impl WsResponse {
    fn ok_simple() -> Self {
        WsResponse::Ok {
            ok: true,
            bundle: None,
            envelope: None,
            kind: None,
            challenge: None,
            challenge_id: None,
        }
    }

    fn ok_bundle(bundle: String) -> Self {
        WsResponse::Ok {
            ok: true,
            bundle: Some(bundle),
            envelope: None,
            kind: None,
            challenge: None,
            challenge_id: None,
        }
    }

    fn ok_envelope(envelope: String, kind: Option<String>) -> Self {
        WsResponse::Ok {
            ok: true,
            bundle: None,
            envelope: Some(envelope),
            kind,
            challenge: None,
            challenge_id: None,
        }
    }

    fn ok_challenge(challenge_id: String, challenge: String) -> Self {
        WsResponse::Ok {
            ok: true,
            bundle: None,
            envelope: None,
            kind: None,
            challenge: Some(challenge),
            challenge_id: Some(challenge_id),
        }
    }

    fn err(msg: impl Into<String>) -> Self {
        WsResponse::Err {
            ok: false,
            error: msg.into(),
        }
    }
}

/// Decode a base64 string into bytes. Uses standard base64 (with padding).
///
/// **Security**: invalid characters are rejected (not silently skipped). This
/// prevents malformed or malicious input from decoding to unexpected bytes that
/// could bypass downstream validation.
pub fn b64_decode(s: &str) -> Result<Vec<u8>, String> {
    let lookup = |c: u8| -> Option<u8> {
        match c {
            b'A'..=b'Z' => Some(c - b'A'),
            b'a'..=b'z' => Some(c - b'a' + 26),
            b'0'..=b'9' => Some(c - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    };
    // Strip whitespace (newlines, spaces, carriage returns) which is valid per RFC 2045.
    let bytes: Vec<u8> = s
        .bytes()
        .filter(|&b| b != b'\n' && b != b'\r' && b != b' ')
        .collect();
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    // Reject invalid characters upfront — do NOT silently skip them.
    for &b in &bytes {
        if b != b'=' && lookup(b).is_none() {
            return Err(format!("invalid base64 character: 0x{b:02X}"));
        }
    }
    // Validate padding: '=' only allowed at the end, and at most 2.
    let non_pad_len = bytes.iter().take_while(|&&b| b != b'=').count();
    let pad_count = bytes.len() - non_pad_len;
    if pad_count > 2 {
        return Err("invalid base64: more than 2 padding characters".to_string());
    }
    // Length must be a multiple of 4 (with padding).
    if !bytes.len().is_multiple_of(4) {
        return Err(format!(
            "invalid base64 length: {} (must be multiple of 4)",
            bytes.len()
        ));
    }
    let mut out = Vec::with_capacity(bytes.len() * 3 / 4);
    let mut iter = bytes.iter().peekable();
    while iter.peek().is_some() {
        let mut vals: [Option<u8>; 4] = [None; 4];
        for slot in vals.iter_mut() {
            *slot = iter
                .next()
                .and_then(|&c| if c == b'=' { None } else { lookup(c) });
        }
        let n = vals.iter().filter(|v| v.is_some()).count();
        if n == 0 {
            break;
        }
        let v0 = vals[0].unwrap_or(0);
        let v1 = vals[1].unwrap_or(0);
        let v2 = vals[2].unwrap_or(0);
        let v3 = vals[3].unwrap_or(0);
        out.push((v0 << 2) | (v1 >> 4));
        if vals[2].is_some() {
            out.push((v1 << 4) | (v2 >> 2));
        }
        if vals[3].is_some() {
            out.push((v2 << 6) | v3);
        }
        if n < 4 {
            break;
        }
    }
    Ok(out)
}

/// Encode bytes to a base64 string (standard, with padding).
pub fn b64_encode(data: &[u8]) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    let mut i = 0;
    while i < data.len() {
        let b0 = data[i];
        let b1 = if i + 1 < data.len() { data[i + 1] } else { 0 };
        let b2 = if i + 2 < data.len() { data[i + 2] } else { 0 };

        out.push(ALPHABET[(b0 >> 2) as usize] as char);
        out.push(ALPHABET[((b0 << 4) & 0x30 | b1 >> 4) as usize] as char);
        if i + 1 < data.len() {
            out.push(ALPHABET[((b1 << 2) & 0x3C | b2 >> 6) as usize] as char);
        } else {
            out.push('=');
        }
        if i + 2 < data.len() {
            out.push(ALPHABET[(b2 & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        i += 3;
    }
    out
}

/// Truncate a recipient_id for logging (data minimization — never log full identifiers).
fn truncate_id(id: &str) -> String {
    if id.len() <= 8 {
        id.to_string()
    } else {
        format!("{}…", &id[..8])
    }
}

/// Map a [`MailboxError`] from `enqueue` to a WS error response.
///
/// A full queue is a distinct, non-retryable condition for the sender, so it gets
/// its own error string rather than being folded into the generic `StoreError` form.
fn mailbox_send_error_response(e: MailboxError) -> WsResponse {
    match e {
        MailboxError::QueueFull => WsResponse::err("QueueFull"),
        MailboxError::Io(msg) => {
            warn!("ws: store io error on envelope send: {msg}");
            WsResponse::err("StoreError")
        }
        // NotFound/Expired are unreachable from enqueue; kept for exhaustiveness.
        other => WsResponse::err(format!("StoreError: {other:?}")),
    }
}

/// Map a [`MailboxError`] from the foreign-kind RE-QUEUE (GRP-6's re-enqueue
/// of an envelope a filtered pickup did not take) to a WS error response.
///
/// Mirrors [`mailbox_send_error_response`] and RES-1's redaction rule: the
/// `Io` class carries raw SQLite text (absolute database path, schema
/// detail) that must never reach the peer, so the peer gets the fixed
/// generic `StoreError` body. The caller logs the detail server-side — with
/// the recipient truncated, the only identifier shape allowed in a log —
/// because the recipient is in scope at the call site, not here. Exposed
/// for tests: the fault is not reachable through the test listener, whose
/// store opens in memory.
pub fn mailbox_requeue_error_response(_e: MailboxError) -> WsResponse {
    // No warn! here: the call site owns the log line (it has the recipient
    // for truncate_id), and this helper must stay signature-stable for the
    // unit test that pins the generic body.
    WsResponse::err("StoreError")
}

/// Map a [`StoreError`] from `prekeys.store` (publish_prekey) to a WS error response.
///
/// Mirrors [`mailbox_send_error_response`]: the `Io` class carries raw SQLite text
/// (absolute database path, schema detail) that must never reach the peer, so it is
/// logged server-side and the peer gets the fixed generic `StoreError` reason. The
/// other variants keep the pre-existing `StoreError: {e:?}` wire form.
fn prekey_store_error_response(e: StoreError) -> WsResponse {
    match e {
        StoreError::Io(msg) => {
            warn!("ws: store io error on publish_prekey: {msg}");
            WsResponse::err("StoreError")
        }
        other => WsResponse::err(format!("StoreError: {other:?}")),
    }
}

/// Handle one request as a fresh, unauthenticated connection. With
/// enforcement on, an owner-only op through this entry point is refused.
pub async fn handle_request(req: WsRequest, state: &Arc<WsState>) -> WsResponse {
    handle_request_on_connection(req, state, &mut ConnectionAuth::new()).await
}

/// Handle a single WS request against the shared state.
///
/// This is the security-critical path: PoW and rate-limit gates are enforced here
/// before any store/pickup operation. Failures return an error response and do NOT
/// perform the requested operation (fail closed / deny by default). `auth` holds the
/// mailboxes this connection has authenticated for, and dies with the connection.
pub async fn handle_request_on_connection(
    req: WsRequest,
    state: &Arc<WsState>,
    auth: &mut ConnectionAuth,
) -> WsResponse {
    // Rate-limit identity: use the recipient_id as the identity key. This is the
    // same per-identity model as the libp2p path.
    let now = Duration::from_secs(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs(),
    );

    match req {
        WsRequest::Challenge { recipient_id } => {
            // Issue a PoW challenge. This op itself is rate-limited to prevent
            // challenge-flooding DoS.
            {
                let mut rl = state.rate_limiter.lock().await;
                if let Err(RateLimitError::Exceeded { .. }) = rl.check(recipient_id.as_bytes(), now)
                {
                    warn!(
                        recipient = %truncate_id(&recipient_id),
                        "ws: rate limit exceeded on challenge request"
                    );
                    return WsResponse::err("RateLimitExceeded");
                }
            }

            let challenge = Challenge::new(POW_CONTEXT, POW_DIFFICULTY);
            let challenge_id = hex::encode(challenge.nonce());
            let wire = challenge.to_wire();
            state
                .challenges
                .lock()
                .await
                .insert(challenge_id.clone(), challenge);
            WsResponse::ok_challenge(challenge_id, b64_encode(&wire))
        }

        WsRequest::Authenticate {
            recipient_id,
            challenge_id,
            owner_key,
            signature,
        } => {
            authenticate_op::handle_authenticate(
                state,
                auth,
                now,
                recipient_id,
                challenge_id,
                owner_key,
                signature,
            )
            .await
        }

        WsRequest::PublishPrekey {
            recipient_id,
            bundle,
            challenge_id,
            pow_solution,
        } => {
            if let Some(refusal) = authenticate_op::refuse_unless_authorised(
                state,
                auth,
                &recipient_id,
                "publish_prekey",
            ) {
                return refusal;
            }
            // 1. Rate limit
            {
                let mut rl = state.rate_limiter.lock().await;
                if let Err(RateLimitError::Exceeded { .. }) = rl.check(recipient_id.as_bytes(), now)
                {
                    warn!(
                        recipient = %truncate_id(&recipient_id),
                        "ws: rate limit exceeded on publish_prekey"
                    );
                    return WsResponse::err("RateLimitExceeded");
                }
            }
            // 2. PoW verification
            if let Err(e) = verify_pow(&challenge_id, &pow_solution, state).await {
                warn!(
                    recipient = %truncate_id(&recipient_id),
                    "ws: pow failed on publish_prekey: {e}"
                );
                return WsResponse::err(format!("PowFailed: {e}"));
            }
            // 3. Store the prekey bundle
            let bundle_bytes = match b64_decode(&bundle) {
                Ok(b) => b,
                Err(e) => return WsResponse::err(format!("InvalidBase64: {e}")),
            };
            let prekey_key = format!("prekey:{recipient_id}");
            if let Err(e) = state
                .prekeys
                .store(&prekey_key, bundle_bytes, DEFAULT_PREKEY_TTL)
            {
                return prekey_store_error_response(e);
            }
            info!(recipient = %truncate_id(&recipient_id), "ws: prekey published");
            WsResponse::ok_simple()
        }

        WsRequest::PublishDiscovery {
            recipient_id,
            discovery,
            challenge_id,
            pow_solution,
        } => {
            if let Some(refusal) = authenticate_op::refuse_unless_authorised(
                state,
                auth,
                &recipient_id,
                "publish_discovery",
            ) {
                return refusal;
            }
            // 1. Rate limit
            {
                let mut rl = state.rate_limiter.lock().await;
                if let Err(RateLimitError::Exceeded { .. }) = rl.check(recipient_id.as_bytes(), now)
                {
                    warn!(
                        recipient = %truncate_id(&recipient_id),
                        "ws: rate limit exceeded on publish_discovery"
                    );
                    return WsResponse::err("RateLimitExceeded");
                }
            }
            // 2. PoW verification
            if let Err(e) = verify_pow(&challenge_id, &pow_solution, state).await {
                warn!(
                    recipient = %truncate_id(&recipient_id),
                    "ws: pow failed on publish_discovery: {e}"
                );
                return WsResponse::err(format!("PowFailed: {e}"));
            }
            // 3. Decode the blob. It is opaque to the store: the rollback guard below parses
            // it only against a stored verified list, and `authenticate` later parses an
            // account's stored device list to bind a linked-device mailbox.
            let discovery_bytes = match b64_decode(&discovery) {
                Ok(b) => b,
                Err(e) => return WsResponse::err(format!("InvalidBase64: {e}")),
            };
            // 4. Size cap, checked BEFORE any store call so an oversize publish
            // cannot evict or truncate the blob already published under this handle.
            if discovery_bytes.len() > discovery::MAX_DISCOVERY_BLOB_BYTES {
                warn!(
                    recipient = %truncate_id(&recipient_id),
                    "ws: discovery blob too large on publish_discovery"
                );
                return WsResponse::err("DiscoveryTooLarge");
            }
            if let Some(refusal) =
                discovery_freshness::refuse_if_rollback(state, &recipient_id, &discovery_bytes)
            {
                return refusal;
            }
            // 5. Store (last write wins).
            if let Err(e) = discovery::store_blob(&state.prekeys, &recipient_id, discovery_bytes) {
                return prekey_store_error_response(e);
            }
            info!(recipient = %truncate_id(&recipient_id), "ws: discovery published");
            WsResponse::ok_simple()
        }

        WsRequest::LookupPrekey { recipient_id } => {
            // Lookup is a read — rate-limited but no PoW required (reading a public
            // prekey bundle is not a resource-intensive operation).
            {
                let mut rl = state.rate_limiter.lock().await;
                if let Err(RateLimitError::Exceeded { .. }) = rl.check(recipient_id.as_bytes(), now)
                {
                    warn!(
                        recipient = %truncate_id(&recipient_id),
                        "ws: rate limit exceeded on lookup_prekey"
                    );
                    return WsResponse::err("RateLimitExceeded");
                }
            }
            // `peek`, not `pickup`: the bundle must stay for the next new contact. Its
            // owner replaces it by publishing again.
            let prekey_key = format!("prekey:{recipient_id}");
            match state.prekeys.peek(&prekey_key) {
                Ok(bundle_bytes) => WsResponse::ok_bundle(b64_encode(&bundle_bytes)),
                Err(StoreError::NotFound) => WsResponse::err("NotFound"),
                Err(StoreError::Expired) => WsResponse::err("Expired"),
                Err(StoreError::Io(msg)) => {
                    warn!("ws: prekey store io error: {msg}");
                    WsResponse::err("StoreError: io failure reading the prekey store")
                }
            }
        }

        WsRequest::LookupDiscovery { recipient_id } => {
            // Lookup is a read — rate-limited but no PoW required (reading an
            // opaque discovery blob is not a resource-intensive operation).
            {
                let mut rl = state.rate_limiter.lock().await;
                if let Err(RateLimitError::Exceeded { .. }) = rl.check(recipient_id.as_bytes(), now)
                {
                    warn!(
                        recipient = %truncate_id(&recipient_id),
                        "ws: rate limit exceeded on lookup_discovery"
                    );
                    return WsResponse::err("RateLimitExceeded");
                }
            }
            match discovery::load_blob(&state.prekeys, &recipient_id) {
                Ok(blob_bytes) => WsResponse::ok_bundle(b64_encode(&blob_bytes)),
                Err(StoreError::NotFound) => WsResponse::err("NotFound"),
                Err(StoreError::Expired) => WsResponse::err("Expired"),
                Err(StoreError::Io(msg)) => {
                    warn!("ws: discovery store io error: {msg}");
                    WsResponse::err("StoreError: io failure reading the discovery store")
                }
            }
        }

        WsRequest::SendEnvelope {
            recipient_id,
            envelope,
            kind,
            challenge_id,
            pow_solution,
        } => {
            // 1. Validate the out-of-band kind against the allow-list BEFORE
            // any state change. The tag is non-content routing metadata, but
            // an unbounded, unvalidated string would let a client grow the
            // relay's kind map with arbitrary values; only the two known
            // kinds (or an absent field) are accepted, and anything else is
            // rejected WITHOUT enqueuing. Deliberately the FIRST gate in the
            // arm — before the rate limiter and the PoW verifier — so an
            // invalid kind fails fast: it consumes no challenge, burns no
            // PoW-verification CPU, and changes no state. Do not move this
            // later in the arm.
            if let Some(kind) = &kind {
                if kind != "direct" && kind != "group" {
                    return WsResponse::err("InvalidKind");
                }
            }
            // 2. Rate limit
            {
                let mut rl = state.rate_limiter.lock().await;
                if let Err(RateLimitError::Exceeded { .. }) = rl.check(recipient_id.as_bytes(), now)
                {
                    warn!(
                        recipient = %truncate_id(&recipient_id),
                        "ws: rate limit exceeded on send_envelope"
                    );
                    return WsResponse::err("RateLimitExceeded");
                }
            }
            // 3. PoW verification
            if let Err(e) = verify_pow(&challenge_id, &pow_solution, state).await {
                warn!(
                    recipient = %truncate_id(&recipient_id),
                    "ws: pow failed on send_envelope: {e}"
                );
                return WsResponse::err(format!("PowFailed: {e}"));
            }
            // 4. Queue the envelope (blind — relay never inspects contents). The
            // kind tag is non-content routing metadata: it is remembered beside
            // the queue (keyed by the envelope's SHA-256), never inside the
            // envelope bytes.
            let envelope_bytes = match b64_decode(&envelope) {
                Ok(b) => b,
                Err(e) => return WsResponse::err(format!("InvalidBase64: {e}")),
            };
            if let Err(e) =
                state
                    .store
                    .enqueue(&recipient_id, envelope_bytes.clone(), state.envelope_ttl)
            {
                if matches!(&e, MailboxError::QueueFull) {
                    warn!(
                        recipient = %truncate_id(&recipient_id),
                        "ws: envelope queue full on send_envelope"
                    );
                }
                return mailbox_send_error_response(e);
            }
            if let Some(kind) = &kind {
                let mut kinds = state.envelope_kinds.lock().await;
                // Reclaim stale entries on the same write that grows the map
                // (FIX 3): bounded work, and acceptable here because every
                // entry only exists after its sender solved the PoW
                // challenge, which bounds how fast the map — and this prune —
                // can grow.
                let tag_now = tag_now();
                prune_expired_kinds(&mut kinds, tag_now);
                kinds.insert(
                    format!("{recipient_id}\u{0}{}", envelope_kind_key(&envelope_bytes)),
                    EnvelopeKind {
                        kind: kind.clone(),
                        // The absolute expiry is captured NOW, at send time,
                        // so the foreign-kind re-queue can preserve the
                        // envelope's original lease (FIX 2). Full precision
                        // (tag_now, not the floored `now`): the store stamps
                        // the row's expiry from full-precision
                        // SystemTime::now(), and a tag must never expire
                        // strictly before its row.
                        expiry: tag_now + state.envelope_ttl,
                    },
                );
            }
            info!(recipient = %truncate_id(&recipient_id), "ws: envelope stored");
            WsResponse::ok_simple()
        }

        WsRequest::PickupEnvelope { recipient_id, kind } => {
            if let Some(refusal) = authenticate_op::refuse_unless_authorised(
                state,
                auth,
                &recipient_id,
                "pickup_envelope",
            ) {
                return refusal;
            }
            // Pickup is a read — rate-limited but no PoW required.
            {
                let mut rl = state.rate_limiter.lock().await;
                if let Err(RateLimitError::Exceeded { .. }) = rl.check(recipient_id.as_bytes(), now)
                {
                    warn!(
                        recipient = %truncate_id(&recipient_id),
                        "ws: rate limit exceeded on pickup_envelope"
                    );
                    return WsResponse::err("RateLimitExceeded");
                }
            }
            // Drop kind entries whose envelope has already expired so the map
            // does not grow without bound across polls (FIX 3, see
            // prune_expired_kinds). Full-precision clock, like with like —
            // see `tag_now`.
            {
                let mut kinds = state.envelope_kinds.lock().await;
                prune_expired_kinds(&mut kinds, tag_now());
            }
            // Deliver the oldest queued envelope whose out-of-band kind the
            // caller accepts (GRP-6). With no filter the oldest live envelope is
            // delivered regardless of tag. With a filter, only envelopes tagged
            // with that kind — or UNTAGGED envelopes, which fall through to any
            // polling loop — are delivered; an envelope tagged with a foreign
            // kind is re-queued (FIFO tail) so the wrong loop can never destroy
            // the other loop's mail. The scan stops after one full lap so a
            // queue holding only foreign-kind envelopes reports NotFound.
            let mut delivered: Option<(Vec<u8>, Option<String>)> = None;
            let mut scanned = 0usize;
            while delivered.is_none() {
                let envelope_bytes = match state.store.dequeue(&recipient_id) {
                    Ok(bytes) => bytes,
                    Err(MailboxError::NotFound) => break,
                    Err(MailboxError::Expired) => break,
                    // RES-1: the Io class is built from rusqlite's error text,
                    // which embeds the store's absolute path and schema detail.
                    // That belongs in the operator's log, never on the wire to a
                    // peer that has only solved the PoW gate.
                    Err(MailboxError::Io(msg)) => {
                        warn!(
                            recipient = %truncate_id(&recipient_id),
                            "ws: store io error on pickup_envelope: {msg}"
                        );
                        return WsResponse::err("StoreError");
                    }
                    Err(e) => return WsResponse::err(format!("StoreError: {e:?}")),
                };
                let key = format!("{recipient_id}\u{0}{}", envelope_kind_key(&envelope_bytes));
                let entry = state.envelope_kinds.lock().await.get(&key).cloned();
                let tag = entry.as_ref().map(|e| e.kind.clone());
                let accepted = match &kind {
                    None => true,
                    // Untagged envelopes fall through to any polling loop.
                    Some(want) => tag.as_deref() == Some(want.as_str()) || tag.is_none(),
                };
                if accepted {
                    if entry.is_some() {
                        // Remove only THIS recipient's entry: the same
                        // ciphertext bytes may be queued for other members
                        // (sender-keys fan-out), and their tags must survive
                        // this delivery.
                        state.envelope_kinds.lock().await.remove(&key);
                    }
                    delivered = Some((envelope_bytes, tag));
                    break;
                }
                // Foreign kind: put it back at the FIFO tail, untouched, and
                // keep its tag so the owning loop still finds it. Re-enqueue
                // with the envelope's REMAINING lease, never a fresh TTL
                // (FIX 2): a refreshed TTL would let an unrequested-kind
                // envelope live forever while the victim's loop keeps
                // polling, and the per-recipient cap would then reject every
                // later send with QueueFull. An envelope already past its
                // recorded expiry is dropped (tag removed) rather than
                // re-queued. Only a TAGGED envelope can be foreign (untagged
                // ones are accepted above), so `entry` is present here.
                //
                // `remaining` is measured against the tag's full-precision
                // clock (tag_now), like with like: the floored `now` would
                // overstate the remaining lease by up to a second, re-arming
                // the row past its tag and reopening the misdelivery window
                // on every poll.
                let tag_now = tag_now();
                let remaining = entry
                    .as_ref()
                    .map(|e| e.expiry.duration_since(tag_now).unwrap_or(Duration::ZERO))
                    .unwrap_or(Duration::ZERO);
                scanned += 1;
                if remaining.is_zero() {
                    state.envelope_kinds.lock().await.remove(&key);
                    if scanned > MAX_PICKUP_SCAN {
                        break;
                    }
                    continue;
                }
                if let Err(err) =
                    state
                        .store
                        .enqueue(&recipient_id, envelope_bytes.clone(), remaining)
                {
                    // The generic body: never fold the store's Io detail (a
                    // SQLite string that can carry a filesystem path) into
                    // the wire error. The helper keeps the detail
                    // server-side; the truncated warn here mirrors the Io
                    // arm on the dequeue path above.
                    warn!(
                        recipient = %truncate_id(&recipient_id),
                        "ws: store error on envelope re-queue: {err:?}"
                    );
                    return mailbox_requeue_error_response(err);
                }
                if scanned > MAX_PICKUP_SCAN {
                    break; // every live envelope is foreign to this caller
                }
            }
            match delivered {
                Some((envelope_bytes, tag)) => {
                    WsResponse::ok_envelope(b64_encode(&envelope_bytes), tag)
                }
                None => WsResponse::err("NotFound"),
            }
        }
    }
}

/// Verify a PoW solution submitted by the client.
///
/// The client must first request a challenge (which returns challenge_id + wire bytes),
/// solve it, and include the solution as `pow_solution` (base64 of solution bytes)
/// along with the `challenge_id` (hex of the challenge nonce) in the request.
///
/// The challenge is single-use: it is removed from the active set on lookup, preventing
/// replay. The solution bytes are base64-decoded (not passed through UTF-8 string
/// conversion) to avoid corruption of binary solution values.
async fn verify_pow(
    challenge_id: &str,
    pow_solution: &str,
    state: &Arc<WsState>,
) -> Result<(), String> {
    let solution = b64_decode(pow_solution).map_err(|e| format!("solution base64 decode: {e}"))?;

    let challenge = {
        let mut challenges = state.challenges.lock().await;
        challenges
            .remove(challenge_id)
            .ok_or_else(|| "challenge not found or already used".to_string())?
    };

    pow::verify(&challenge, &solution).map_err(|e: PowError| match e {
        PowError::Invalid { difficulty } => {
            format!("invalid solution ({difficulty} bits)")
        }
        PowError::MalformedChallenge { reason } => format!("malformed challenge: {reason}"),
    })
}

/// Handle a single WebSocket connection.
async fn handle_connection(stream: WebSocketStream<TcpStream>, state: Arc<WsState>) {
    let mut ws = stream;
    let mut auth = ConnectionAuth::new();
    while let Some(msg_result) = ws.next().await {
        match msg_result {
            Ok(Message::Text(text)) => {
                let req: WsRequest = match serde_json::from_str(&text) {
                    Ok(r) => r,
                    Err(e) => {
                        warn!("ws: malformed request: {e}");
                        let resp = WsResponse::err(format!("MalformedRequest: {e}"));
                        let _ = ws
                            .send(Message::Text(serde_json::to_string(&resp).unwrap().into()))
                            .await;
                        continue;
                    }
                };
                let resp = handle_request_on_connection(req, &state, &mut auth).await;
                let resp_json = serde_json::to_string(&resp)
                    .unwrap_or_else(|_| r#"{"ok":false,"error":"InternalError"}"#.to_string());
                if ws.send(Message::Text(resp_json.into())).await.is_err() {
                    break;
                }
            }
            Ok(Message::Binary(_)) => {
                warn!("ws: binary frame rejected (text-only protocol)");
                let resp = WsResponse::err("BinaryFramesNotAllowed");
                let _ = ws
                    .send(Message::Text(serde_json::to_string(&resp).unwrap().into()))
                    .await;
            }
            Ok(Message::Close(_)) => {
                info!("ws: connection closed");
                break;
            }
            Ok(_) => {} // Ping/Pong handled by tungstenite
            Err(e) => {
                warn!("ws: connection error: {e}");
                break;
            }
        }
    }
}

/// Run the WebSocket listener on the given address.
///
/// This is the main entry point for the WS bridge. It spawns a task per connection,
/// each sharing the same `Arc<WsState>` (store, rate limiter, challenges).
pub async fn run_ws_listener(
    addr: SocketAddr,
    rate_limit_per_minute: u32,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let listener = TcpListener::bind(addr).await?;
    serve_listener(listener, rate_limit_per_minute, None).await
}

/// Run the WS accept loop on an already-bound [`TcpListener`].
///
/// This is split out from [`run_ws_listener`] so the relay binary can bind the
/// listener eagerly (surfacing a port-in-use error as a clear startup failure)
/// and then hand it off to a spawned task.
pub async fn serve_listener(
    listener: TcpListener,
    rate_limit_per_minute: u32,
    store_path: Option<&std::path::Path>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    // The store is opened once, here, before any connection is accepted: every
    // accepted connection shares this state. An
    // unopenable configured path fails closed before the listener serves.
    let state = Arc::new(WsState::open_stores(rate_limit_per_minute, store_path)?);
    serve_listener_with_state(listener, rate_limit_per_minute, state).await
}

/// Run the WS accept loop on an already-bound listener with pre-opened stores.
///
/// Used by the binary entry point, which opens the durable store synchronously
/// (fail-closed) before spawning the listener task. The handles are moved into
/// the shared [`WsState`]; every accepted connection clones them.
pub async fn serve_listener_with_stores(
    listener: TcpListener,
    rate_limit_per_minute: u32,
    store: Mailbox,
    prekeys: RelayStore,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let state = Arc::new(WsState::from_stores(rate_limit_per_minute, store, prekeys));
    serve_listener_with_state(listener, rate_limit_per_minute, state).await
}

/// Shared accept loop: the store(s) are already built; just accept and spawn.
async fn serve_listener_with_state(
    listener: TcpListener,
    _rate_limit_per_minute: u32,
    state: Arc<WsState>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    loop {
        let (tcp_stream, peer_addr) = listener.accept().await?;
        let state = state.clone();
        tokio::spawn(async move {
            info!(peer = %peer_addr, "ws: connection accepted");
            let ws_stream = match tokio_tungstenite::accept_async(tcp_stream).await {
                Ok(s) => s,
                Err(e) => {
                    warn!(peer = %peer_addr, "ws: handshake failed: {e}");
                    return;
                }
            };
            handle_connection(ws_stream, state).await;
        });
    }
}

/// A handle to a running WS listener, for testing. Dropping it stops the listener
/// and aborts the accept loop.
pub struct WsListenerHandle {
    pub addr: SocketAddr,
    join: Option<tokio::task::JoinHandle<()>>,
}

impl Drop for WsListenerHandle {
    fn drop(&mut self) {
        if let Some(join) = self.join.take() {
            join.abort();
        }
    }
}

/// Start a WS listener on a random localhost port, returning the bound address.
/// For testing only — the production path uses `run_ws_listener`.
pub async fn start_ws_listener_for_test(rate_limit_per_minute: u32) -> WsListenerHandle {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let state = Arc::new(WsState::new(rate_limit_per_minute));

    let join = tokio::spawn(async move {
        loop {
            match listener.accept().await {
                Ok((tcp_stream, peer_addr)) => {
                    let state = state.clone();
                    tokio::spawn(async move {
                        let ws_stream = match tokio_tungstenite::accept_async(tcp_stream).await {
                            Ok(s) => s,
                            Err(e) => {
                                warn!(peer = %peer_addr, "ws: handshake failed: {e}");
                                return;
                            }
                        };
                        handle_connection(ws_stream, state).await;
                    });
                }
                Err(e) => {
                    warn!("ws: accept error: {e}");
                    break;
                }
            }
        }
    });

    WsListenerHandle {
        addr,
        join: Some(join),
    }
}

/// Start a WS listener on a random localhost port with a SHORTENED envelope
/// TTL, so expiry behaviour (FIX 2 / FIX 3) is observable over the wire in a
/// test. For testing only — production uses `DEFAULT_ENVELOPE_TTL`.
pub async fn start_ws_listener_for_test_with_ttl(
    rate_limit_per_minute: u32,
    envelope_ttl: Duration,
) -> WsListenerHandle {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mut state = WsState::new(rate_limit_per_minute);
    state.envelope_ttl = envelope_ttl;
    let state = Arc::new(state);

    let join = tokio::spawn(async move {
        loop {
            match listener.accept().await {
                Ok((tcp_stream, peer_addr)) => {
                    let state = state.clone();
                    tokio::spawn(async move {
                        let ws_stream = match tokio_tungstenite::accept_async(tcp_stream).await {
                            Ok(s) => s,
                            Err(e) => {
                                warn!(peer = %peer_addr, "ws: handshake failed: {e}");
                                return;
                            }
                        };
                        handle_connection(ws_stream, state).await;
                    });
                }
                Err(e) => {
                    warn!("ws: accept error: {e}");
                    break;
                }
            }
        }
    });

    WsListenerHandle {
        addr,
        join: Some(join),
    }
}

// ── Browser-side client ──────────────────────────────────────────────────────
//
// `WsRelayClient` is the browser-facing client that talks to the WS listener.
// It is a reference implementation: the WASM binding layer (`core/bindings/wasm`)
// can wrap the same logic. The key security property is **fail closed**: if the
// relay connection is unavailable at send time, the client returns an `Err`
// rather than silently dropping the message.

/// Errors returned by [`WsRelayClient`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WsClientError {
    /// The relay connection could not be established or was lost. The client
    /// **fails closed** — the caller must handle this and never silently drop
    /// the message.
    ConnectionUnavailable,
    /// The relay returned an error response.
    Relay(String),
    /// A PoW challenge could not be solved (e.g. difficulty too high).
    PowFailed(String),
    /// Base64 decode failure on a relay response.
    Decode(String),
    /// The requested prekey bundle or envelope was not found.
    NotFound,
}

impl std::fmt::Display for WsClientError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            WsClientError::ConnectionUnavailable => {
                write!(
                    f,
                    "relay connection unavailable — message not sent (fail closed)"
                )
            }
            WsClientError::Relay(msg) => write!(f, "relay error: {msg}"),
            WsClientError::PowFailed(msg) => write!(f, "PoW solve failed: {msg}"),
            WsClientError::Decode(msg) => write!(f, "decode error: {msg}"),
            WsClientError::NotFound => write!(f, "not found"),
        }
    }
}

impl std::error::Error for WsClientError {}

/// A client for the WebSocket relay bridge.
///
/// This is the browser-side counterpart to `run_ws_listener`. It connects to
/// the relay, requests PoW challenges, solves them, and performs
/// publish/lookup/send/pickup operations. **Fail closed**: if the connection
/// is unavailable at send time, operations return `Err(ConnectionUnavailable)`
/// rather than silently dropping the message.
pub struct WsRelayClient {
    stream: Option<
        tokio_tungstenite::WebSocketStream<
            tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
        >,
    >,
}

impl WsRelayClient {
    /// Connect to a relay at the given WebSocket URL.
    ///
    /// Returns `Err(ConnectionUnavailable)` if the connection fails — the
    /// caller must handle this and never silently drop the message.
    pub async fn connect(addr: SocketAddr) -> Result<Self, WsClientError> {
        let url = format!("ws://{addr}");
        match tokio_tungstenite::connect_async(url).await {
            Ok((stream, _)) => Ok(Self {
                stream: Some(stream),
            }),
            Err(_) => Err(WsClientError::ConnectionUnavailable),
        }
    }

    /// Ensure the stream is available; return a mutable reference or fail closed.
    fn stream_mut(
        &mut self,
    ) -> Result<
        &mut tokio_tungstenite::WebSocketStream<
            tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
        >,
        WsClientError,
    > {
        self.stream
            .as_mut()
            .ok_or(WsClientError::ConnectionUnavailable)
    }

    /// Send a JSON request and return the JSON response.
    async fn round_trip(
        &mut self,
        req: serde_json::Value,
    ) -> Result<serde_json::Value, WsClientError> {
        let stream = self.stream_mut()?;
        stream
            .send(Message::Text(req.to_string().into()))
            .await
            .map_err(|_| WsClientError::ConnectionUnavailable)?;
        loop {
            match stream.next().await {
                Some(Ok(Message::Text(text))) => {
                    return serde_json::from_str(&text)
                        .map_err(|e| WsClientError::Relay(format!("invalid JSON response: {e}")));
                }
                Some(Ok(_)) => continue,
                Some(Err(_)) => return Err(WsClientError::ConnectionUnavailable),
                None => {
                    // Stream closed — mark it as unavailable and fail closed.
                    self.stream = None;
                    return Err(WsClientError::ConnectionUnavailable);
                }
            }
        }
    }

    /// Request a PoW challenge, solve it, and return `(challenge_id, pow_solution)`.
    pub async fn solve_challenge(
        &mut self,
        recipient_id: &str,
    ) -> Result<(String, String), WsClientError> {
        let req = serde_json::json!({
            "op": "challenge",
            "recipient_id": recipient_id,
        });
        let resp = self.round_trip(req).await?;
        if resp["ok"] != true {
            return Err(WsClientError::Relay(
                resp["error"]
                    .as_str()
                    .unwrap_or("unknown error")
                    .to_string(),
            ));
        }
        let challenge_b64 = resp["challenge"]
            .as_str()
            .ok_or_else(|| WsClientError::Relay("missing challenge field".into()))?;
        let challenge_id = resp["challenge_id"]
            .as_str()
            .ok_or_else(|| WsClientError::Relay("missing challenge_id field".into()))?
            .to_string();

        let challenge_wire = b64_decode(challenge_b64)
            .map_err(|e| WsClientError::Decode(format!("challenge wire: {e}")))?;

        // Wire format: context_len(2 BE) || context || nonce(16) || difficulty(4 BE)
        let context_len = u16::from_be_bytes([challenge_wire[0], challenge_wire[1]]) as usize;
        let nonce = &challenge_wire[2 + context_len..2 + context_len + 16];
        let difficulty = u32::from_be_bytes([
            challenge_wire[2 + context_len + 16],
            challenge_wire[2 + context_len + 16 + 1],
            challenge_wire[2 + context_len + 16 + 2],
            challenge_wire[2 + context_len + 16 + 3],
        ]);

        let mut preimage = Vec::new();
        preimage.extend_from_slice(&challenge_wire[2..2 + context_len]);
        preimage.extend_from_slice(nonce);

        // Brute-force the solution
        let mut counter: u64 = 0;
        let solution = loop {
            let suffix = counter.to_le_bytes();
            if check_pow_difficulty(&preimage, &suffix, difficulty) {
                break suffix.to_vec();
            }
            counter += 1;
            if counter > (1u64 << 32) {
                return Err(WsClientError::PowFailed("exceeded iteration limit".into()));
            }
        };

        Ok((challenge_id, b64_encode(&solution)))
    }

    /// Publish a prekey bundle for the given recipient.
    pub async fn publish_prekey(
        &mut self,
        recipient_id: &str,
        bundle: &[u8],
    ) -> Result<(), WsClientError> {
        let (challenge_id, pow_solution) = self.solve_challenge(recipient_id).await?;
        let req = serde_json::json!({
            "op": "publish_prekey",
            "recipient_id": recipient_id,
            "bundle": b64_encode(bundle),
            "challenge_id": challenge_id,
            "pow_solution": pow_solution,
        });
        let resp = self.round_trip(req).await?;
        if resp["ok"] == true {
            Ok(())
        } else {
            Err(WsClientError::Relay(
                resp["error"]
                    .as_str()
                    .unwrap_or("unknown error")
                    .to_string(),
            ))
        }
    }

    /// Look up a prekey bundle for the given recipient.
    pub async fn lookup_prekey(&mut self, recipient_id: &str) -> Result<Vec<u8>, WsClientError> {
        let req = serde_json::json!({
            "op": "lookup_prekey",
            "recipient_id": recipient_id,
        });
        let resp = self.round_trip(req).await?;
        if resp["ok"] == true {
            let bundle_b64 = resp["bundle"]
                .as_str()
                .ok_or_else(|| WsClientError::Relay("missing bundle field".into()))?;
            b64_decode(bundle_b64).map_err(WsClientError::Decode)
        } else {
            let err = resp["error"].as_str().unwrap_or("unknown error");
            if err == "NotFound" || err == "Expired" {
                Err(WsClientError::NotFound)
            } else {
                Err(WsClientError::Relay(err.to_string()))
            }
        }
    }

    /// Publish an opaque discovery blob for the given recipient.
    ///
    /// The relay stores the blob without parsing it; it reads an account's stored
    /// device list only when a linked device authenticates. The server caps it at
    /// `discovery::MAX_DISCOVERY_BLOB_BYTES` and rejects an oversize publish with
    /// `DiscoveryTooLarge` *before* touching the stored blob, so a failed oversize
    /// publish leaves the previous blob intact.
    pub async fn publish_discovery(
        &mut self,
        recipient_id: &str,
        blob: &[u8],
    ) -> Result<(), WsClientError> {
        let (challenge_id, pow_solution) = self.solve_challenge(recipient_id).await?;
        let req = serde_json::json!({
            "op": "publish_discovery",
            "recipient_id": recipient_id,
            "discovery": b64_encode(blob),
            "challenge_id": challenge_id,
            "pow_solution": pow_solution,
        });
        let resp = self.round_trip(req).await?;
        if resp["ok"] == true {
            Ok(())
        } else {
            Err(WsClientError::Relay(
                resp["error"]
                    .as_str()
                    .unwrap_or("unknown error")
                    .to_string(),
            ))
        }
    }

    /// Look up the opaque discovery blob for the given recipient.
    ///
    /// Mirrors [`Self::lookup_prekey`]: the relay reuses the `bundle` response
    /// field for the opaque blob. Only `NotFound`/`Expired` map to
    /// [`WsClientError::NotFound`]; transport, server and decode failures keep
    /// their original error.
    pub async fn lookup_discovery(&mut self, recipient_id: &str) -> Result<Vec<u8>, WsClientError> {
        let req = serde_json::json!({
            "op": "lookup_discovery",
            "recipient_id": recipient_id,
        });
        let resp = self.round_trip(req).await?;
        if resp["ok"] == true {
            let bundle_b64 = resp["bundle"]
                .as_str()
                .ok_or_else(|| WsClientError::Relay("missing bundle field".into()))?;
            b64_decode(bundle_b64).map_err(WsClientError::Decode)
        } else {
            let err = resp["error"].as_str().unwrap_or("unknown error");
            if err == "NotFound" || err == "Expired" {
                Err(WsClientError::NotFound)
            } else {
                Err(WsClientError::Relay(err.to_string()))
            }
        }
    }

    /// Send a Sealed Sender envelope to the given recipient.
    pub async fn send_envelope(
        &mut self,
        recipient_id: &str,
        envelope: &[u8],
    ) -> Result<(), WsClientError> {
        let (challenge_id, pow_solution) = self.solve_challenge(recipient_id).await?;
        let req = serde_json::json!({
            "op": "send_envelope",
            "recipient_id": recipient_id,
            "envelope": b64_encode(envelope),
            "challenge_id": challenge_id,
            "pow_solution": pow_solution,
        });
        let resp = self.round_trip(req).await?;
        if resp["ok"] == true {
            Ok(())
        } else {
            Err(WsClientError::Relay(
                resp["error"]
                    .as_str()
                    .unwrap_or("unknown error")
                    .to_string(),
            ))
        }
    }

    /// Pick up a Sealed Sender envelope for the given recipient.
    pub async fn pickup_envelope(&mut self, recipient_id: &str) -> Result<Vec<u8>, WsClientError> {
        let req = serde_json::json!({
            "op": "pickup_envelope",
            "recipient_id": recipient_id,
        });
        let resp = self.round_trip(req).await?;
        if resp["ok"] == true {
            let envelope_b64 = resp["envelope"]
                .as_str()
                .ok_or_else(|| WsClientError::Relay("missing envelope field".into()))?;
            b64_decode(envelope_b64).map_err(WsClientError::Decode)
        } else {
            let err = resp["error"].as_str().unwrap_or("unknown error");
            if err == "NotFound" || err == "Expired" {
                Err(WsClientError::NotFound)
            } else {
                Err(WsClientError::Relay(err.to_string()))
            }
        }
    }

    /// Close the connection explicitly.
    pub async fn close(&mut self) {
        if let Some(mut stream) = self.stream.take() {
            let _ = stream.close(None).await;
        }
    }
}

/// Check if a PoW solution meets the difficulty (mirrors pow::meets_difficulty).
fn check_pow_difficulty(preimage: &[u8], suffix: &[u8], difficulty: u32) -> bool {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(preimage);
    hasher.update(suffix);
    let digest = hasher.finalize();

    let full_bytes = (difficulty / 8) as usize;
    if digest.len() < full_bytes || digest[..full_bytes].iter().any(|b| *b != 0) {
        return false;
    }
    let extra_bits = difficulty % 8;
    if extra_bits == 0 {
        return true;
    }
    let mask = 0xFFu8 << (8 - extra_bits);
    (digest[full_bytes] & mask) == 0
}

// Simple hex encoding (avoid pulling in another dependency).
mod hex {
    pub fn encode(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use protocol::relay_auth::sign_relay_auth;
    use rand::TryRngCore;

    /// MD-7: the discovery helpers round-trip an opaque blob through a live
    /// in-process relay, and a failed oversize publish must not corrupt the
    /// stored blob or the client's challenge/session state for the next lookup.
    #[tokio::test]
    async fn discovery_publish_lookup_round_trip_and_oversize_failure() {
        let handle = start_ws_listener_for_test(60).await;
        let mut client = WsRelayClient::connect(handle.addr)
            .await
            .expect("connect to the in-process relay");

        // publish_discovery is owner-only: authenticate for the key-derived bare id first.
        let owner =
            libsignal_protocol::IdentityKeyPair::generate(&mut rand::rngs::OsRng.unwrap_err());
        let peer = b64_encode(&owner.identity_key().serialize());
        client
            .authenticate(&peer, &owner)
            .await
            .expect("authenticate must succeed for the owner's own mailbox");

        // Deterministic 1024-byte blob: 1024 bytes -> 1368 base64 chars.
        let blob: Vec<u8> = (0..1024).map(|i| (i % 256) as u8).collect();
        assert_eq!(blob.len(), 1024);

        client
            .publish_discovery(&peer, &blob)
            .await
            .expect("publish_discovery must succeed for a 1024-byte blob");

        let first = client
            .lookup_discovery(&peer)
            .await
            .expect("first lookup_discovery must succeed");
        assert_eq!(
            first, blob,
            "the first lookup must return the exact 1024 bytes"
        );

        let second = client
            .lookup_discovery(&peer)
            .await
            .expect("second lookup_discovery must succeed");
        assert_eq!(
            second, blob,
            "the second lookup must return the exact 1024 bytes"
        );

        // Unknown handle -> NotFound.
        let missing = client.lookup_discovery("peer-missing").await;
        assert!(
            matches!(&missing, Err(WsClientError::NotFound)),
            "an unknown handle must map to WsClientError::NotFound, got: {missing:?}"
        );

        // Oversize publish (65537 > 65536 cap) must fail, without assuming a variant.
        let oversize = vec![0xA5u8; 65_537];
        let oversize_result = client.publish_discovery(&peer, &oversize).await;
        assert!(
            oversize_result.is_err(),
            "a 65537-byte publish must be rejected, got: {oversize_result:?}"
        );

        // The failed publish must not have corrupted the stored blob or the
        // client's session state: the next lookup still returns the original bytes.
        let after_failure = client
            .lookup_discovery(&peer)
            .await
            .expect("lookup after a failed oversize publish must still succeed");
        assert_eq!(
            after_failure, blob,
            "the failed oversize publish must not corrupt the stored blob"
        );
    }

    #[test]
    fn b64_round_trip() {
        let data = vec![0u8, 1, 2, 3, 255, 254, 253];
        let encoded = b64_encode(&data);
        let decoded = b64_decode(&encoded).unwrap();
        assert_eq!(decoded, data);
    }

    #[test]
    fn b64_empty() {
        let encoded = b64_encode(&[]);
        assert_eq!(encoded, "");
        let decoded = b64_decode("").unwrap();
        assert!(decoded.is_empty());
    }

    #[test]
    fn truncate_id_short_unchanged() {
        assert_eq!(truncate_id("short"), "short");
    }

    #[test]
    fn truncate_id_long_truncated() {
        assert_eq!(truncate_id("very-long-recipient-id"), "very-lon…");
    }

    #[test]
    fn b64_rejects_invalid_chars() {
        // Invalid characters must be rejected, not silently skipped.
        let result = b64_decode("AB!D");
        assert!(result.is_err(), "invalid base64 char must be rejected");
    }

    #[test]
    fn b64_rejects_bad_padding() {
        // More than 2 padding chars is invalid.
        let result = b64_decode("AB===");
        assert!(result.is_err(), "excess padding must be rejected");
    }

    #[test]
    fn b64_rejects_bad_length() {
        // Length not a multiple of 4 is invalid.
        let result = b64_decode("ABC");
        assert!(result.is_err(), "bad length must be rejected");
    }

    #[test]
    fn mailbox_send_error_response_maps_queue_full_distinctly() {
        // A full queue must surface as its own error string, not the generic
        // StoreError form, so the sender can distinguish "backlog full" from a
        // storage failure.
        match mailbox_send_error_response(MailboxError::QueueFull) {
            WsResponse::Err { ok, error } => {
                assert!(!ok, "QueueFull must be an error response");
                assert_eq!(
                    error, "QueueFull",
                    "QueueFull must map to the distinct QueueFull error string"
                );
            }
            other => panic!("expected an error response, got: {other:?}"),
        }
    }

    #[test]
    fn mailbox_send_error_response_folds_other_variants_into_store_error() {
        match mailbox_send_error_response(MailboxError::NotFound) {
            WsResponse::Err { ok, error } => {
                assert!(!ok, "non-QueueFull must be an error response");
                assert!(
                    error.starts_with("StoreError: "),
                    "non-QueueFull variants keep the StoreError form, got: {error}"
                );
            }
            other => panic!("expected an error response, got: {other:?}"),
        }
    }

    // ── RES-1: a store error crossing the wire must not carry store detail ────
    //
    // `MailboxError::Io` is built from `rusqlite::Error::to_string()`, so it embeds
    // an absolute database path and schema detail. That text is for the operator's
    // log, never for a peer that has only solved the PoW gate.

    /// The raw store text must not reach the peer: the Io class maps to the fixed
    /// generic reason, and none of the sensitive substrings survive.
    #[test]
    fn io_error_response_does_not_leak_store_detail() {
        let secret = "unable to open database file: /tmp/relay-secret/relay.db";
        match mailbox_send_error_response(MailboxError::Io(secret.to_string())) {
            WsResponse::Err { ok, error } => {
                assert!(!ok, "an Io store error must be an error response");
                assert_eq!(
                    error, "StoreError",
                    "the Io class must map to the fixed generic StoreError string"
                );
                for sentinel in [
                    "/tmp/relay-secret",
                    "relay.db",
                    "unable to open database file",
                    "Io(",
                ] {
                    assert!(
                        !error.contains(sentinel),
                        "the response body must not contain {sentinel:?}, got: {error}"
                    );
                }
            }
            other => panic!("expected an error response, got: {other:?}"),
        }
    }

    /// Only the Io class changes: every other variant keeps its existing wire form,
    /// so a "return one string for everything" refactor is caught.
    #[test]
    fn io_error_response_keeps_other_variants_distinct() {
        for (variant, expected) in [
            (MailboxError::NotFound, "StoreError: NotFound"),
            (MailboxError::QueueFull, "QueueFull"),
            (MailboxError::Expired, "StoreError: Expired"),
        ] {
            match mailbox_send_error_response(variant) {
                WsResponse::Err { ok, error } => {
                    assert!(!ok, "a store failure must be an error response");
                    assert_eq!(
                        error, expected,
                        "non-Io variants must keep their existing wire form"
                    );
                }
                other => panic!("expected an error response, got: {other:?}"),
            }
        }
    }

    /// The publish_prekey store path must sanitize the same way: `StoreError::Io`
    /// carries raw SQLite text (absolute database path, schema detail) that must
    /// never reach a peer that has only solved the PoW gate.
    #[test]
    fn prekey_store_error_response_does_not_leak_store_detail() {
        let secret = "unable to open database file: /tmp/relay-secret/relay.db";
        match prekey_store_error_response(StoreError::Io(secret.to_string())) {
            WsResponse::Err { ok, error } => {
                assert!(!ok, "an Io store error must be an error response");
                assert_eq!(
                    error, "StoreError",
                    "the Io class must map to the fixed generic StoreError string"
                );
                for sentinel in [
                    "/",
                    ".db",
                    "unable to open database file",
                    "Io(",
                    "/tmp/relay-secret",
                    "relay.db",
                ] {
                    assert!(
                        !error.contains(sentinel),
                        "the response body must not contain {sentinel:?}, got: {error}"
                    );
                }
            }
            other => panic!("expected an error response, got: {other:?}"),
        }
    }

    /// Only the Io class changes on the publish path too: NotFound/Expired keep the
    /// pre-existing `StoreError: {e:?}` wire form.
    #[test]
    fn prekey_store_error_response_keeps_other_variants_distinct() {
        for (variant, expected) in [
            (StoreError::NotFound, "StoreError: NotFound"),
            (StoreError::Expired, "StoreError: Expired"),
        ] {
            match prekey_store_error_response(variant) {
                WsResponse::Err { ok, error } => {
                    assert!(!ok, "a store failure must be an error response");
                    assert_eq!(
                        error, expected,
                        "non-Io variants must keep their existing wire form"
                    );
                }
                other => panic!("expected an error response, got: {other:?}"),
            }
        }
    }

    /// A `MakeWriter` that appends everything written to a shared buffer, so a test
    /// can assert on what the server-side log actually received.
    #[derive(Clone, Default)]
    struct CapturedLog(Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for CapturedLog {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// The peer gets the generic reason, but the operator still gets the full detail
    /// server-side — sanitizing the wire must not blind the log.
    #[test]
    fn io_error_response_logs_store_detail_server_side() {
        let secret = "unable to open database file: /tmp/relay-secret/relay.db";
        let sink = CapturedLog::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer({
                let sink = sink.clone();
                move || sink.clone()
            })
            .with_ansi(false)
            .with_max_level(tracing::Level::TRACE)
            .finish();
        tracing::subscriber::with_default(subscriber, || {
            let _ = mailbox_send_error_response(MailboxError::Io(secret.to_string()));
        });
        let logged = String::from_utf8_lossy(&sink.0.lock().unwrap()).into_owned();
        assert!(
            logged.contains(secret),
            "the raw store error must be logged server-side, got: {logged:?}"
        );
    }

    /// A unique, not-yet-existing store path under the system temp dir.
    fn res1_temp_store_path(tag: &str) -> std::path::PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system clock")
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("relay-res1-{}-{tag}-{nanos}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        dir.join("relay-store.db")
    }

    /// The pickup arm must sanitize a store Io failure exactly like the send path:
    /// the peer gets the generic reason, not the raw SQLite text.
    ///
    /// The WS listener builds its store in memory with no injection point, so the
    /// fault is forced on a file-backed mailbox and driven through the real request
    /// handler — the same code path a bridge pickup takes.
    #[tokio::test]
    async fn pickup_io_error_response_does_not_leak_store_detail() {
        let path = res1_temp_store_path("pickup-io");
        let mailbox = Mailbox::open(&path, 8).expect("open a file-backed mailbox");
        // Break the schema out from under the open handle so the next dequeue fails
        // with a store Io error instead of NotFound.
        {
            let conn = rusqlite::Connection::open(&path).expect("raw sqlite open");
            conn.execute_batch("DROP TABLE envelopes;")
                .expect("drop the envelopes table");
        }
        let state = Arc::new(WsState {
            store: mailbox,
            ..WsState::new(60)
        });

        // Pickup is owner-only: authenticate this connection for the key-derived mailbox
        // through the real handler before driving the pickup.
        let owner =
            libsignal_protocol::IdentityKeyPair::generate(&mut rand::rngs::OsRng.unwrap_err());
        let recipient_id = b64_encode(&owner.identity_key().serialize());
        let mut auth = ConnectionAuth::new();
        let challenge_id = match handle_request_on_connection(
            WsRequest::Challenge {
                recipient_id: recipient_id.clone(),
            },
            &state,
            &mut auth,
        )
        .await
        {
            WsResponse::Ok {
                challenge_id: Some(id),
                ..
            } => id,
            other => panic!("challenge must succeed, got: {other:?}"),
        };
        // Sign the nonce the relay stored for this challenge, the same bytes it verifies against.
        let nonce = *state
            .challenges
            .lock()
            .await
            .get(&challenge_id)
            .expect("the challenge just issued must be stored")
            .nonce();
        let signature = sign_relay_auth(&owner, &recipient_id, &nonce).expect("sign must succeed");
        let authenticated = handle_request_on_connection(
            WsRequest::Authenticate {
                recipient_id: recipient_id.clone(),
                challenge_id,
                owner_key: b64_encode(&owner.identity_key().serialize()),
                signature: b64_encode(&signature),
            },
            &state,
            &mut auth,
        )
        .await;
        assert!(
            matches!(authenticated, WsResponse::Ok { .. }),
            "authenticate must succeed, got: {authenticated:?}"
        );

        let sink = CapturedLog::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer({
                let sink = sink.clone();
                move || sink.clone()
            })
            .with_ansi(false)
            .with_max_level(tracing::Level::TRACE)
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);

        let resp = handle_request_on_connection(
            WsRequest::PickupEnvelope {
                recipient_id: recipient_id.clone(),
                // No kind filter: this test exercises the store-error arm, not
                // kind routing.
                kind: None,
            },
            &state,
            &mut auth,
        )
        .await;

        match resp {
            WsResponse::Err { ok, error } => {
                assert!(!ok, "a store failure must be an error response");
                assert_eq!(
                    error, "StoreError",
                    "the pickup Io arm must return the fixed generic StoreError string"
                );
                for sentinel in ["/tmp/", "relay-store.db", "no such table", "Io("] {
                    assert!(
                        !error.contains(sentinel),
                        "the response body must not contain {sentinel:?}, got: {error}"
                    );
                }
            }
            other => panic!("expected an error response, got: {other:?}"),
        }

        // Sanitizing the wire must not blind the operator, and the log must stay
        // data-minimized: the raw detail is logged, the full identifier is not.
        let logged = String::from_utf8_lossy(&sink.0.lock().unwrap()).into_owned();
        assert!(
            logged.contains("no such table"),
            "the raw store error must still be logged server-side, got: {logged:?}"
        );
        assert!(
            !logged.contains(&recipient_id),
            "the full recipient_id must never be logged, got: {logged:?}"
        );
    }
}
