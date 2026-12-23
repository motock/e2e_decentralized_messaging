# To-do list

Open work, most important first. Written 2026-12-23, after the group
invitation work merged (main at `02e98a2`). Nothing here is started.

The web client is good for testing between your own machines. Items 1 to 6
are what stand between that and letting other people use it.

## 1. Read the security wording and design (human review)

Not code. The signed group message design and the documents that describe it
were written and checked by an AI agent and have had no human review.

- `docs/threat-model.md`: the paragraph "Group membership is the creator's to
  change (web client)".
- `spec/v0.md`: section 7.2 "Signed sender" and section 7.3 "Group invitations
  and membership".
- The trade-off to confirm: group messages are signed with the sender's
  identity key, so a member can prove to an outsider what another member
  sent. Deniability inside a group is given up.

## 2. Check device-list keys are canonical

`SignedDeviceList::validate` in `core/protocol/src/device_list.rs` checks only
the length of an identity key. A non-canonical key (for example `05` followed
by 32 zero bytes) has signatures that can be forged about half the time. The
group code already refuses such keys (`core/protocol/src/group_frame.rs`,
`core/protocol/src/group_id.rs`); the device list does not.

## 3. Relay rate limit can lock a person out

The relay allows 60 operations a minute, counted against the mailbox an
operation names. A person's own polling shares that budget with everyone
looking them up, so anyone can stop a person receiving mail with 60 lookups a
minute. Needs a redesign (count by caller, or separate budgets for the owner
and for strangers), not a bigger number.

## 4. Group mail arrives only while the Group view is open

- Group mail is fetched only while the Group view is open.
- There is no unread marker or notice for a waiting invitation, or for mail
  stored for a group that is not open.
- A leave reaches the other members only when the creator's client has that
  group open. Until then the others still list, and send to, the person who
  left.

This is the first thing a new user would trip over.

## 5. One-time prekey pool

A client publishes one reusable key bundle with no one-time prekey, and the
relay hands the same bundle to everyone who asks. Decided on 2026-12-21 as
"reusable now, pool later". The pool is the "later": it restores the forward
secrecy of the first message in a conversation.

## 6. Remaining production gaps

Smaller than the items above, each documented as a known limit today:

- **Changing relays.** Keys stay on a relay for up to a day after a client
  stops using it, so a contact can deliver to a relay you no longer read and
  see "Sent".
- **Newly linked devices.** A contact with your conversation already open
  keeps sending to the devices they knew about until they reload.
- **Device-linking messages are not sealed.** The relay can see which
  mailboxes are linking. Decided as "skip and document".
- **Unknown-invitation leave.** A leave that names an invitation the creator
  has no record of is ignored.
- **Held mail limit.** At most 32 messages are kept for a group while its
  invitation is unanswered; later ones are dropped.

## 7. Desktop app is unchecked

The desktop (Tauri) client has not been run against any of the web work from
December: mailbox authentication in a real session, sealed sender, several
relays, or groups by invitation. Group invitations were scoped to the web
client only, so desktop and web users cannot share a group.

## 8. Tests that should be fixed or added

- `clients/web/tests/app_group_transport_wiring.test.tsx`, "with no stored
  list the app dials only the single configured relay", fails now and then on
  a developer Mac and passes in CI.
- The real-browser run in CI does not cover backup, safety-number
  verification in a direct conversation, device revocation, or several
  relays.

## 9. Files over the 1,000-line target

Split by concern before adding more to them:

| File | Lines |
|---|---|
| `relay/src/ws.rs` | 2,137 |
| `clients/web/src/useGroupConversation.ts` | 1,655 |
| `clients/web/src/App.tsx` | 1,204 |
| `clients/web/src/group_recipients_floor.test.ts` | 1,180 |
| `core/protocol/src/device_list.rs` | 1,136 |
| `core/protocol/src/fanout.rs` | 1,079 |
| `core/bindings/wasm/src/lib.rs` | 1,017 |

## 10. Housekeeping

- Close Dependabot PR #249 (`@testing-library/jest-dom` 7 to 8) without
  merging; it was reviewed on 2026-12-21 and should not go in as it is.
- `core/bindings/wasm/src/lib.rs` line 536 still says the sender's public key
  seeds the initial chain key. That was the defect fixed by GRP-1 and GRP-2;
  the comment is stale and misleads readers.
- The Local Development Setup section of `CLAUDE.md` is still the template
  placeholder.
- The development machine's internal disk runs close to full, which has
  broken pipeline runs before.
