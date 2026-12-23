# Threat Model

Status: draft, pending security-engineer sign-off.
Scope: the architecture described in `PLAN.md` — Signal Protocol crypto core (`libsignal`)
over a hybrid P2P + blind-relay transport (`libp2p`, Kademlia DHT, Circuit Relay v2).

This document defines the adversaries we design against, the trust boundaries between
components, and — per component — what is and is not trusted, and what metadata leaks.
It does not re-derive the security properties of the Signal Protocol itself (X3DH/PQXDH,
Double Ratchet, Sender Keys); those are taken as given from upstream `libsignal` and are
out of scope for re-analysis here, except where our integration could weaken them.

---

## 1. Assets

What we are protecting, in priority order:

1. **Message plaintext** — content of 1:1 and group messages.
2. **Long-term identity private keys** — the device's Curve25519 identity keypair (used for
   X3DH/PQXDH key agreement and, via XEdDSA, for signing); compromise is equivalent to full
   impersonation.
3. **Session state** — Double Ratchet chain keys, Sender Keys; compromise breaks forward
   secrecy for affected messages.
4. **Social graph / contact metadata** — who talks to whom, and when.
5. **Presence / liveness** — whether a user is currently online and reachable.
6. **Local message history** — stored ciphertext-derived plaintext at rest on a device.

---

## 2. Adversaries

| Adversary | Capability | Goal |
|---|---|---|
| **Network observer** | Can see all traffic on the wire (ISP, Wi-Fi operator, nation-state passive intercept). Cannot break Noise or TLS-grade crypto, cannot compromise endpoints. | Learn who is communicating with whom, when, and how much; deanonymize users; build a social graph. |
| **Malicious/compromised relay operator** | Runs (or has compromised) a store-and-forward relay node. Sees everything that transits the relay: connection metadata, envelope timing/size, source/destination routing info. Does not have any party's private keys. | Read message content; learn the social graph; selectively drop, delay, duplicate, or reorder messages; deny service. |
| **Malicious DHT peer** | Participates in the Kademlia DHT as one or more node identities (including Sybil nodes). Can answer or poison lookups it is queried for, observe queries routed through it. | Map social graph via query patterns; serve stale/forged prekey bundles to enable impersonation or session-establishment attacks; censor discovery of a target. |
| **Attacker with a lost/stolen device** | Has physical possession of an unlocked or partially-locked device, or extracts its storage. Does not have the user's separate devices or their keys. | Read local message history and session/identity key material; impersonate the user from that device going forward. |
| **Malicious or compromised contact** | A legitimate, verified conversation partner whose account or device has been compromised, or who is acting in bad faith. | Read messages sent to them (unavoidable — they are an intended recipient); attempt to pivot compromise to others (e.g., poison group Sender Key state). |
| **Global passive adversary** | Network observer at internet-backbone scale, correlating timing/volume across many vantage points simultaneously. | De-anonymize via traffic analysis even without reading any single hop's metadata in isolation. |
| **Handle-squatter / discovery-layer impersonator** | Publishes a prekey bundle to the DHT under a handle before the legitimate owner does, or races a republish. Does not have the legitimate owner's identity key. | Get a victim's contacts to establish a session with the attacker's identity instead of the real owner (a TOFU gap at the *discovery* layer, distinct from message-content TOFU). |
| **Compromised primary device (device-linking abuse)** | Has compromised a user's *primary* device specifically (not just any device, see lost/stolen below), and so holds its device-linking signing authority. | Sign and link a rogue device into the account; that rogue device then has standing as a "legitimate" linked device until detected and revoked. Revocation semantics are in `spec/v0.md` §8, but a compromised primary can sign a device list that keeps the rogue device in — see §5.3 and `spec/v0.md` §8.5. |

Out of scope for v1 (acknowledged, not designed against): an adversary who can compel or
backdoor the `libsignal` library itself, and a fully active global adversary capable of
real-time traffic confirmation attacks across the entire relay/DHT network (mitigations for
the latter — padding of group and device-linking messages (sealed 1:1 messages are already padded
to 256-byte blocks), mixnet/Tor transport — are tracked as Phase 9 hardening per `PLAN.md` §7
and §10, not v1).

---

## 3. Trust Boundaries

```
┌──────────────┐        ┌───────────────┐        ┌──────────────┐
│  Device A    │  Noise  │  DHT / Relay  │  Noise │   Device B   │
│ (full trust) │◄──────►│ (zero trust)   │◄──────►│ (full trust) │
└──────────────┘        └───────────────┘        └──────────────┘
       │                                                  │
       │            Signal Protocol E2E layer             │
       └──────────────────────────────────────────────────┘
                 (only boundary plaintext crosses)
```

- **Device boundary**: the only place plaintext exists is in memory on the sender's and
  recipient's own devices, and on disk inside the encrypted SQLCipher store. Crossing this
  boundary in any other direction (to a relay, a DHT peer, or another of the user's devices
  without an established session) must never carry plaintext.
- **Network boundary**: every hop outside a device — relay, DHT peer, or transit network —
  is **zero-trust** for content. Noise transport encryption is defense-in-depth on this
  boundary (keeps casual network observers from seeing wire-level metadata they wouldn't
  otherwise need), but the design must hold even if every relay and DHT peer is hostile.
- **Multi-device boundary**: a user's own additional devices are a *separate* trust domain
  from each other until explicitly linked (QR pairing + safety-number confirmation per
  `PLAN.md` §4). An unlinked device has no implicit trust just because it shares an account
  in the future history-sync sense. Unlinking a device revokes it (`spec/v0.md` §8); the
  revoked device's messages are rejected once the signed device-list update is observed.

---

## 4. Per-Layer Trust and Metadata Exposure

### 4.1 Crypto layer (`libsignal`: X3DH/PQXDH, Double Ratchet, Sender Keys, Sealed Sender)

- **Trusted to**: provide confidentiality, integrity, and forward secrecy for message content
  between sessions that have been correctly established and verified; detect tampering or
  replay of ciphertext.
- **Not trusted to**: protect against a compromised endpoint (a device that already has the
  plaintext or the session keys), or against a user skipping safety-number verification.
- **Sealed 1:1 envelope caveat**: the web and desktop clients seal every 1:1 direct envelope to
  the recipient's identity key, in a project-specific layer (`core/crypto/src/sealed_envelope.rs`,
  `spec/v0.md` §5). It is **not** libsignal's Sealed Sender API and has no sender certificate, so
  it gives the relay no sender *authentication*: the recipient's inner libsignal session is what
  authenticates the sender. It does not hide the sender's network identity (source IP at the time
  the client connects). It is a confidentiality control on the sender identity, not a
  network-anonymity guarantee. `core/transport/src/sealed_sender.rs` is not used by any client.
  Group messages are sealed to each recipient device in the web client; device-linking messages are not sealed. See §4.5 and §5.1.
- **Metadata that still leaks at this layer**: message size and approximate timing of
  encrypt/decrypt operations to anyone who already has ciphertext — i.e., this layer protects
  *content*, not *traffic shape*. Sealed 1:1 messages are padded to 256-byte blocks before the
  ratchet (`spec/v0.md` §5), so their length is hidden only to that granularity. Group and
  device-linking messages are not padded.

### 4.2 Protocol layer (session lifecycle, prekey management, envelope format)

- **Trusted to**: correctly bind ciphertext to a specific sender/session and reject malformed
  or out-of-order envelopes safely (fail closed, never fall back to plaintext).
- **Not trusted to**: hide the *existence* of an envelope from anything that handles it in
  transit — envelope headers needed for routing (recipient routing hint, timestamp, size) are
  visible to relays and DHT peers by necessity. The sealed 1:1 envelope hides the *sender* of a
  1:1 message from the relay, but not the *recipient* or the *existence* of a message.
- **Metadata exposure**: recipient identity/routing hint, approximate envelope size, delivery
  timestamp are visible to the relay that stores/forwards it. The sender is hidden from the relay
  for 1:1 envelopes and for group envelopes from the web client, and visible for device-linking envelopes (see §4.5). The recipient
  always learns the sender, by design: the recipient must decrypt and authenticate the sender.

### 4.3 Storage layer (SQLCipher, local keys/sessions/messages)

- **Trusted to**: keep identity keys, session state, and message history encrypted at rest
  such that the storage file alone (without the passphrase/key) is unreadable.
- **Not trusted to**: protect against an adversary with the device unlocked, with the
  passphrase, or with access to key material held in OS keychain/secure-enclave equivalents
  if those are themselves compromised. This is the layer directly implicated by the
  **lost/stolen device** adversary (§5.3).
- **Metadata exposure**: none to remote parties; locally, file existence/size on disk reveals
  that the app is in use and approximate history volume to anyone with filesystem access who
  lacks the decryption key.

### 4.4 Transport layer (`libp2p`: Noise, QUIC/TCP, Kademlia DHT, Circuit Relay v2, GossipSub)

> **Not used by the shipped clients.** The web and desktop clients connect to relays over
> WebSocket (TLS when the address is `wss://`) and do not use this layer. This section describes
> library code in `core/transport`.

- **Trusted to**: provide point-to-point confidentiality/integrity against passive network
  observers between any two libp2p endpoints (Noise), and to route/discover peers.
- **Not trusted to**: hide *who is talking to whom* from a relay or DHT peer that is itself
  one of the endpoints in a Noise session — Noise protects the channel, not the participants'
  identities from each other. It is also not trusted to provide anonymity against a global
  passive adversary correlating connection timing across many vantage points (§2, out of
  scope for v1).
- **Metadata exposure**: this is the layer with the largest metadata surface — see §5.1 and
  §5.2 for relay- and DHT-specific detail.

### 4.5 Relay layer (self-hostable store-and-forward node)

- **Trusted to**: store and forward opaque ciphertext envelopes for offline delivery, within a bounded TTL, without being able to decrypt them. The relay's state now persists across restarts; envelopes survive restarts and are retained only until their TTL expires, enforced by wall‑clock expiry. The store uses plain SQLite via rusqlite without SQLCipher, so there is no at‑rest encryption; this is an accepted limitation because the relay only holds sender‑encrypted ciphertext and the threat model already assumes a relay can read its own storage.
- **Explicitly not trusted with**: message content (protected by the E2E layer above it, independent of relay behavior). For 1:1 envelopes the sender identity is sealed from the relay (§4.1, §4.5 metadata); group envelopes from the web client are sealed to each recipient device (below); device-linking envelopes are not sealed. A relay is assumed **actively malicious** in this model, not merely curious — see §5.1.
- **1:1 sender identity is sealed from the relay.** Each 1:1 direct envelope is sealed to the recipient's identity key, so the relay sees neither the sender's identity hash nor the sender's identity key in a first-contact PreKey header. The residual metadata exposure for 1:1 traffic is as follows. The web client sends 1:1 envelopes, and looks up a peer's prekey bundle and device list, on a WebSocket that never authenticates; it authenticates only on the separate socket it picks mail up from. The desktop client opens a fresh unauthenticated connection per send and authenticates only on its pickup connection. The relay still sees the recipient mailbox id, envelope size and timing, the envelope kind tag (`direct`), and the client's IP address on both sockets. For 1:1 messages the length is hidden only to 256-byte granularity, because the plaintext is padded before the ratchet; timing is still visible. Group and device-linking messages are not padded, so their exact length is visible. A relay can therefore correlate a sending socket with an authenticated socket from the same address, or by timing. It also sees connection timing and the retention of undelivered envelopes for up to the TTL window. Group and device-linking messages are covered by the next two points. A mailbox id is the base64 of the owner's 33-byte public identity key. Abuse control (a sender flooding a relay) is the separate proof‑of‑work/rate‑limiting item in `PLAN.md` §3 and §10.
- **Group messages are sealed to each recipient device (web client).** The web client encrypts a group message once, then seals that ciphertext separately to each recipient device's identity key with the same `SealedEnvelope-v1` construction as 1:1 (spec/v0.md §7.2), and sends the copies on a WebSocket that never authenticates. The relay no longer sees the member keys inside a group message, so it cannot read the sender from them. It still sees each recipient mailbox id, the envelope kind tag (`group`), envelope size and timing, and the client's IP address. Group messages are not padded: their size grows with the member count and the message length. One group message arrives as a burst of same-sized envelopes on one connection, so the relay can link the mailboxes that received it to each other, and so learn the group's recipients, though not which account sent it. A receiver discards a group envelope that does not open; there is no fallback to the unsealed form, so every web client in a group must be upgraded together. The desktop client has no group messaging.
- **Group membership is the creator's to change (web client).** A group's ID is derived from its creator's identity key and a random salt, and invitations, answers and member lists travel in sealed 1:1 messages (spec/v0.md §7.3), so the relay sees them only as 1:1 mail. A client believes an invitation only from the key that derives the group ID, and replaces its member list only with a higher-revision list from that key, so a member or an outsider cannot add or remove anyone. The creator is fully trusted for membership: a compromised creator device can add anyone, and the only sign the other members get is the member list their clients show. Each group message is signed by the sending device's identity key and names its author under the encryption (spec/v0.md §7.2), so one member cannot pass a message off as another's. The cost is deniability: a member can show a signed message to an outsider as proof of who sent it. Residual gaps: a member who leaves keeps being sent messages until the creator's client is open on that group and passes the leave on (the leaver's client does not read them, but a modified client could); anyone who knows a recipient ID can send it group mail, which is discarded unread unless it is for a group the client holds or is invited to; and mail kept for an invited group (at most 32 per group) is stored sealed in the browser database until the invitation is answered.
- **Device-linking messages are not sealed.** Sealing them would not hide what the relay learns. A device proves ownership of its `link:` and `account:device` mailboxes to the relay (spec/v0.md §6.2), and the account's signed device list, which names every linked device, is published to the relay in the clear. The relay can link a new device to its account from those alone.
- **Several relays.** A client can be configured with up to 8 relays. It proves ownership of its mailbox to each one and publishes its keys to each one, so every configured relay learns the mailbox id, the published keys, and the client's IP address. A message is handed to the first relay that accepts it. A relay that accepts a message and then drops it still loses that message, because the sender does not learn whether the recipient picked it up. Relays do not forward to each other, so two people need at least one relay in common. A relay hands a published prekey bundle to every sender who asks for it, until its owner publishes a new one, so any number of new contacts can start a session from it. The bundle carries a signed prekey and a Kyber prekey but no one-time prekey, so a new contact's first messages have weaker forward secrecy than a one-time prekey would give: someone who records them and later obtains the recipient's signed prekey and identity key can read them, until the recipient replies and the ratchet moves on. A pool of one-time prekeys is planned and not built.
- **Enforces**: mailbox ownership. Draining a mailbox and replacing its prekey bundle or discovery blob require a per-connection proof (`authenticate`, spec/v0.md §6.2) that the connection holds the identity key the mailbox id is bound to; proof of work alone no longer suffices.

### 4.55 Web client layer (browser/WASM: reduced threat model)

- **Trusted to**: keep identity keys, session state, and message history encrypted at rest in
  the browser profile's IndexedDB (AES-256-GCM via WebCrypto, fail-closed on a bad key or
  corrupt data), and to derive safety numbers from the real identity keys.
- **Not trusted to**: provide enclave-grade key protection — browsers have no secure enclave,
  so key material in WASM/IndexedDB is weaker than on mobile/desktop. This is the documented
  **reduced threat model** for web (`PLAN.md` §5): the client ships with a clear in-app
  warning about it, shown before first use (`threatModelWarning()` in `clients/web/src/api.ts`).
- **Metadata exposure**: none beyond the transport layers above while messages are in flight;
  locally, the same filesystem/profile risks as §4.3 apply, plus the browser profile itself —
  clearing site data or opening another profile loses identity and history (backup
  export/import is the only recovery path).
- **Status note**: this layer is implemented and covered by the web test suite; the
  *reduced* rating is about the platform's key-storage strength, not about missing features.

### 4.6 DHT layer (Kademlia peer/prekey-bundle discovery)

> **Not used by the shipped clients.** No client publishes to or queries a DHT today; a peer's
> keys are looked up on a relay (§4.5). This section describes library code in `core/transport`.

- **Trusted to**: eventually resolve a lookup for a peer's current address or prekey bundle,
  assuming a quorum of honest nodes along the lookup path.
- **Explicitly not trusted with**: returning a *correct* result without independent
  verification — prekey bundles fetched via the DHT must be authenticated (signed by the
  owning identity key) before use, precisely because DHT peers are untrusted. A query
  response is a hint, not a fact, until cryptographically verified.
- **Metadata exposure**: the identity/handle being looked up is visible to every DHT node on
  the lookup path; query frequency and pattern from a given network vantage point can reveal
  who is trying to reach whom, even without reading any message content. See §5.2.

---

## 5. Adversary Scenarios (acceptance-criteria coverage)

### 5.1 Compromised relay

**Scenario**: a relay operator is malicious from the start, or a legitimate relay is
compromised by an attacker who gains full read/write access to its storage and logic.

- **Cannot do**: decrypt message content (Signal Protocol E2E), forge a valid envelope that the
  recipient's session state will accept (integrity-protected).
- **Can do**: identify the sender of a device-linking message; link the mailboxes that receive one group message to each other, because the copies arrive as a burst of same-sized envelopes on one connection (§4.5, spec/v0.md §7.2); for 1:1 envelopes and web-client group envelopes, see only the sending connection's source IP and
  timing, and correlate that with an authenticated pickup connection from the same address or time
  window (§4.5); see recipient routing hints, envelope sizes and arrival/pickup
  timestamps for everything it handles; correlate connection source IPs with recipient hints over time to
  build a partial social/usage graph for users who route through it; drop, delay, duplicate,
  or reorder envelopes (availability/integrity-of-delivery attack, not confidentiality); 
  refuse service entirely (DoS against users who depend on that relay).
- **Mitigation already in design**: relays are swappable (§ Locked decisions in `PLAN.md`) —
  a single malicious relay cannot prevent delivery if the client retries via another relay or direct P2P. The sealed 1:1 envelope (§4.1) bounds what a compromised relay learns about the sender of a 1:1 message: the sender identity is not visible to it, though the sending IP and timing are. Group messages from the web client are sealed the same way (§4.5); device-linking messages get no such bound. Wall‑clock TTL enforcement bounds how long a compromised relay can retain undelivered envelopes.
- **Residual risk / open item**: a relay that is the *only* one a recipient is reachable
  through can still mount a targeted denial-of-service or timing-correlation attack; relay
  diversity is a deployment-level mitigation, not a protocol guarantee, and should be called
  out to operators/users.
- **Mailbox ownership residual risk (spec/v0.md §6.2)**: the ownership proof does not
  constrain a malicious relay, and it discloses identity bindings to that relay:
  - (a) at authentication time the relay learns which identity key owns which mailbox: a NEW
    device's key for its `link:` mailbox before linking completes, and each linked device's key
    for its `account:device` mailbox;
  - (b) a compromised account primary key still owns every mailbox of that account, because it
    can sign a device list naming any key;
  - (c) a linked device stops being able to authenticate once its account's stored device list
    expires (7-day discovery TTL), until the primary republishes it;
  - (d) a malicious relay can simply ignore enforcement. This control protects users from other
    relay clients, not from the relay operator;
  - (e) revoking a linked device cuts its relay access from its next owner-only op, but envelopes
    it already picked up are not recalled;
  - (f) the relay refuses a device-list rollback on `publish_discovery` (a list whose version is
    lower than the stored one is refused with `StaleDeviceList`), but two different lists with the
    SAME version are both accepted, because the primary key signs both. The guard also resets when
    the stored list expires after the 7-day discovery TTL: a rollback then succeeds until the
    primary republishes.

### 5.2 Malicious DHT peer

> **Not used by the shipped clients.** No client publishes to or queries a DHT today; a peer's
> keys are looked up on a relay (§4.5). This section describes library code in `core/transport`.

**Scenario**: an attacker controls one or more nodes in the Kademlia DHT, potentially via a
Sybil attack (many node identities) to increase the probability of being on a target's lookup
path.

- **Cannot do**: forge a prekey bundle that passes signature verification against the
  claimed identity key, or silently swap in their own key without that mismatch being
  detectable by a client that checks the signature (this is why prekey bundles **must** be
  signed and verified client-side, not trusted as DHT responses).
- **Can do**: refuse to answer a lookup (censorship of discovery for a specific target, an
  availability attack); return a stale prekey bundle if the legitimate one is past its
  replenishment and the DHT peer is the sole intermediary that hasn't synced the latest
  record (degrades to old-but-still-valid behavior, not key substitution, *if* the client
  verifies signatures); observe the identity/handle being queried, which leaks intent to
  contact that party to anyone running enough Sybil nodes to land on the query path.
- **Mitigation already in design**: signed prekey bundles (the DHT is explicitly "not trusted
  with" returning correct data unverified, §4.6); a sender can fall back to an out-of-band
  invite (QR/link) rather than depending solely on DHT-mediated discovery.
- **Residual risk / open item**: Sybil-driven query-pattern surveillance of the DHT is a
  metadata leak the current design does not fully close; tracked under "Metadata via DHT
  participation" in `PLAN.md` §10 (Sealed Sender, padding of group and device-linking messages,
  optional Tor transport are Phase 9 mitigations, not v1; 1:1 sealed messages are already padded).

### 5.3 Lost or stolen device

**Scenario**: an attacker gains physical possession of a device that is locked, partially
locked (e.g., screen lock bypassed but disk not separately encrypted), or fully unlocked.

- **If the device is locked and disk encryption (SQLCipher store + OS-level full-disk
  encryption) is intact and the attacker lacks the unlock credential**: message history,
  session state, and identity keys remain confidential. This is the floor the storage layer
  (§4.3) must guarantee.
- **If the device is unlocked, or the attacker has the unlock credential**: the attacker has
  full access to local message history and can impersonate the user *from that device* going
  forward (send messages, respond in existing sessions) until the compromise is detected and
  the device is unlinked/revoked.
- **Mitigation already in design**: per-device identity keys (§ Multi-Device in `PLAN.md` §4)
  mean a stolen device does not expose the user's *other* devices' keys or sessions —
  blast radius is limited to that one device's sessions and local history. Forward secrecy
  (Double Ratchet) limits exposure of *past* messages even if a current chain key is
  recovered, but does not protect messages already decrypted and stored in local history.
- **Revocation semantics now specified**: the unlink/revoke flow this bullet used to flag as
  unspecified is defined in `spec/v0.md` §8 — unlinking a device revokes its `DeviceAddress`,
  removes its `PreKeyBundle` from the account's `DiscoveryRecord`, tears down existing sessions,
  and rejects its Sealed Sender certificates (no shipped client issues or checks them yet), propagated as a signed, monotonically versioned
  device list. The wire shapes remain Phase 6 (`PLAN.md` Phase 6) work.
- **Residual risk / open item**: revocation is *eventually consistent*, not instantaneous — a
  peer that has not yet observed the device-list update still accepts the stolen device's
  messages, and the revoked device itself cannot be reached (`spec/v0.md` §8.3, §8.5). Revoking
  the *primary* device is not covered by `spec/v0.md` §8 and is an open item (`spec/v0.md` §7);
  it is the "compromised primary device" adversary in §2 above. Remote wipe is out of scope for a
  server-less design and is documented as a known limitation (`spec/v0.md` §8.5), not silently
  gapped.

### 5.4 Network observer

**Scenario**: a passive adversary observes all traffic on the path between a device and the
relays/DHT/peers it talks to (ISP, Wi-Fi operator, or nation-state passive collection), without
compromising any endpoint.

- **Cannot do**: read message content (E2E encryption) or read Noise-protected transport
  payloads between libp2p endpoints.
- **Can do**: see that a device is communicating, with which IP addresses/relays, at what
  times, how often, and with what approximate volume — i.e., full traffic-analysis metadata
  even though content and most identifiers are encrypted in transit. A sufficiently
  well-positioned observer (e.g., one watching both ends of a conversation) can perform timing
  correlation to link sender and recipient activity even without reading any envelope contents.
- **Mitigation already in design**: Noise transport encryption prevents trivial content/SNI-
  style inspection. The sealed 1:1 envelope keeps the sender identity of 1:1 messages from the
  relay itself, a privileged observer (§4.5). Group messages from the web client are sealed to each recipient device (§4.5). Device-linking messages are not sealed, so the relay can read their sender.
- **Residual risk / open item**: 1:1 messages are padded only to 256-byte blocks, group and
  device-linking messages are not padded, and there is no cover traffic in v1, so message timing
  and the size bucket remain a side channel; optional Tor/mixnet transport is explicitly deferred to
  Phase 9 (`PLAN.md` §7, §10). Until then, a network observer's traffic-analysis capability
  should be stated plainly to users in-app, not implied away by "it's encrypted."

---

## 6. Summary: What Leaks Where

| Layer | Sees content? | Sees sender identity? | Sees recipient identity? | Sees timing/volume? |
|---|---|---|---|---|
| Crypto/Protocol (E2E) | No | 1:1: No, sealed to the recipient (§4.5). Groups (web client): No, sealed to each recipient device (§4.5). Device linking: not sealed | Necessarily, to route | N/A (this is the layer being measured against) |
| Relay (malicious) | No | 1:1: No (sealed), but source IP and timing are visible. Groups (web client): No (sealed), but one send links its recipient mailboxes to each other. Device linking: Yes | Yes (routing hint) | Yes |
| DHT peer (malicious) | No | N/A (no message transits the DHT) | Yes (the identity being looked up) | Yes (query timing) |
| Network observer | No | No (Noise hides it from off-path observers) | No (Noise), but can correlate via timing | Yes |
| Lost/stolen device (unlocked) | Yes (local history) | Yes (it's the user's own device) | Yes | Yes (local history) |

No layer below the device boundary ever sees message plaintext. The dominant residual risk
across this entire design is **traffic-analysis metadata** (who/when/how-much, not what) —
this is consistent with the "Metadata via DHT participation" risk already flagged in
`PLAN.md` §10 and is the primary motivation for the Phase 9 hardening items. The sealed 1:1 envelope
is wired into the web and desktop clients, and sealed 1:1 messages are padded to 256-byte blocks
(`core/crypto/src/message_padding.rs`). Sealed Sender (`core/transport/src/sealed_sender.rs`) is
library code that no client uses. Padding of group and device-linking messages, Sealed Sender, and
optional Tor/mixnet transport remain open hardening items. Group messages are sealed to each recipient device in the web client (§4.5). Device-linking messages are not sealed.

---

## 7. Sign-off

This document requires review and sign-off by the security-engineer persona before the
Phase 0 "Foundations" deliverable is considered complete, per the acceptance criteria for
this story and `CLAUDE.md`'s mandatory security review for changes touching crypto,
identity, transport, or key storage design.

- [ ] Security-engineer review completed

**Sign-off status: NOT signed off.** No independent security-engineer review of this
threat model has been performed. What blocks it: the review this section requires must
be granted by the security-engineer persona; the implementing agent authored this
document and cannot grant it on its own behalf, and self-sign-off would not be an
independent review. This record states the blocker plainly rather than claiming a
completed sign-off.

| Reviewer | Date | Comments |
|---|---|---|
| Security-engineer persona (required) | — | Sign-off NOT obtained: no independent security-engineer review of this threat model has been performed. Blocked pending that review. |

