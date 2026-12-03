# Cipher — product truth

Cipher is a quiet, end-to-end encrypted chat. Messages are sealed in the
browser and the server only ever stores ciphertext. This document states
exactly what that buys you — and what it does not.

## The short version

- The server **cannot read your messages.** Message bodies exist as
  AES-256-GCM ciphertext on disk; the content keys are wrapped with each
  participant's RSA-OAEP public key and stored alongside.
- The server **can see metadata**: who talks to whom, when, how often, and
  roughly how large each message is. It also sees your username, email, and
  avatar URL. If that matters, it is not fixed by this design.
- The server **cannot re-attribute new messages.** Every new message's body is
  AES-GCM authenticated with additional data (AAD) that binds it to the
  sender, recipient, recipient key id and a random per-message nonce. A server
  (or anyone with database write access) that replays a stored ciphertext as
  if it came from someone else produces a message the client fails closed on.
  Legacy messages stored before the nonce existed are **not** sender-bound.
- Nothing here prevents the server from serving you a tampered frontend while
  you are loading the app. Trust comes from reviewing the code you run (it is
  in this repo), not from the server's promises.

## Who can message you

There is no user directory and no global search. You start a conversation by
creating a **single-use invite link** and sending it to one person out of band.

- A link expires after 7 days, can be revoked, and each account may hold at
  most 10 active links. The raw token is shown once; only its SHA-256 hash is
  stored.
- Opening the link shows the inviter's username and avatar. Nothing is
  accepted until the recipient signs in and presses **Accept invite**.
- Accepting creates a mutual connection. Only connected pairs — or pairs with
  messages from before invite-only mode — can read a thread, send a message,
  or fetch the other profile/public key. Socket typing events are gated the
  same way.
- A link is a **bearer capability**. Anyone who has it and is signed in can
  accept it; it is not bound to an email address or username. Send it to one
  person, not a group. Revoking stops future accepts but does not undo a
  connection that already exists.
- The server sees the invite graph (who invited whom), timestamps, and
  outcomes. It never sees the raw token after creation, and the token is
  stripped from the URL as soon as the app boots.

Existing conversations are grandfathered: if two accounts already exchanged
messages, they keep access without a new invite. New accounts cannot message
anyone until an invite is accepted.

## How a message is sealed

1. The sender generates a random 256-bit content key (AES-GCM) and a random
   16-byte nonce.
2. The message body is encrypted with that content key. The AES-GCM
   `additionalData` is a canonical JSON string binding the message to the
   sender id, recipient id, recipient key id and nonce.
3. The content key is wrapped **twice**: once with the sender's own public
   key (`forSender`) and once with the recipient's (`forRecipient`).
4. Both wrapped copies, the IV and the algorithm name are uploaded as the
   message payload, with the nonce stored alongside it. The plaintext never
   leaves the browser — the browser test suite asserts this over real network
   traffic.

Opening a message rebuilds the same AAD from the message ids, nonce and key id
and passes it to `crypto.subtle.decrypt`. Any mismatch — a different claimed
sender, recipient, key or nonce, or an altered ciphertext — fails closed and
shows as *"encrypted for a different device."*

Each device keeps its own RSA-2048 key pair in IndexedDB under
`keyPair:<userId>`. The public half is uploaded to the server so others can
seal messages to you; the private half never leaves the device.

## Honest limitations

- **No forward secrecy.** Keys are long-lived per account/device. Someone
  who steals your private key *and* obtains stored ciphertext can read
  everything sealed to that key. Rotating your key (`Settings → Rotate key`)
  stops future messages but does not retroactively protect old ones.
- **One device, one key.** There is no multi-device sync. A second device
  generates its own key pair; older messages remain sealed to the first
  device's key and show as *"encrypted for a different device."* This is
  deliberate fail-closed behavior, not a bug.
- **No key verification.** Fingerprints are shown (Settings → your key
  fingerprint) but there is no out-of-band verification flow. The first key
  the server hands you is trusted (TOFU).
- **Legacy messages are not sender-bound.** Messages stored before the nonce
  was introduced carry no AAD and therefore no cryptographic proof of who
  sent them; they still decrypt for compatibility. New messages always carry
  a nonce and are sender-bound.
- **No deletion guarantees.** Deleting messages client-side does not remove
  them from the server's database; there is no retention policy beyond what
  you control by self-hosting.
- **Ciphertext availability ≠ confidentiality.** The server can withhold or
  corrupt messages (fail-closed: they render as locked), but it cannot read
  them.

## What is deliberately absent

- No third-party critical path: no CDNs, no analytics, no fonts from
  external hosts, no crash reporters. The only network endpoints the app
  talks to are the API/socket origin it is served from, plus user-supplied
  avatar URLs (images only, `https:` only).
- No server-side rendering of message content. The API rejects payloads
  that include a plaintext `text` field.
- No avatars generated server-side. Avatar URLs are sanitized (only
  `http(s)` survives) and rendered as images in the browser; empty falls
  back to a monogram.

## Roles and states you will see

| State | Meaning |
| --- | --- |
| `E2EE Active` | Keys present for the current account in this browser. |
| `hold your decryption key` | Signup note: your key lives only here. |
| `encrypted for a different device` | Key missing or rotated; copy cannot be opened here. |
| `Decrypted in browser` | Message body opened successfully with the local private key. |
| `✓ sent` / `✓ read` | Delivery/read receipt — metadata only, not content. |
| `cipher dossier` | Per-message inspection: copy names, algorithm, key id, authenticity (sender-bound or legacy), byte sizes. |

## Operational truth (self-hosting)

- Node.js ≥ 20 and MongoDB are the only runtime dependencies.
- Secrets: set `JWT_SECRET` in production (development falls back to a
  throwaway value). Nothing else is required to boot.
- The API serves the built frontend from `frontend/dist` in production;
  CORS is locked to `FRONTEND_URL` and WebSocket upgrades share the same
  origin.
- Rate limits: 30 requests/15 min on auth endpoints, 300/15 min general,
  413 payload cap. These protect availability, not confidentiality.
