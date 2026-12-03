# Cipher — Invite-only messaging (design)

Date: 2026-12-03
Status: approved direction (A); security review in progress
Scope: backend invites/connections + access gating; frontend invite flow; tests. No crypto changes.

## Intent

Today any signed-in user can find anyone by username prefix and open a thread. That is an open DM surface. Replace it with invite-only messaging: a user creates a single-use link, the recipient opens it, signs up or logs in, explicitly accepts, and only then can the two exchange messages. Global user search is removed. Existing threads keep working.

Success: a stranger cannot discover users, open a thread, read a thread, fetch a profile/key, or send a typing indicator. The invite flow works from a cold browser through signup to an open conversation, and the invite token never leaks into logs, the DOM after boot, or a third-party request.

## Goals

- Single-use, expiring, revocable invite links (default 7 days, max 10 active per user).
- Mutual `Connection` created on acceptance; messaging/thread/profile access gated on it.
- Grandfathering: any pair with a prior message keeps access (no migration needed).
- Remove the global user directory; sidebar becomes conversations + invite + local filter.
- Full-page `/invite/<token>` flow through auth, with explicit acceptance (never auto-accept).
- Automated functional + security coverage (race, IDOR, XSS, enumeration, rate limits).

## Non-goals

- No email delivery, no email invites.
- No blocking/reporting/contact deletion.
- No multi-device or key changes.
- No router; the invite deep link is handled at boot.
- No invite deep link to a specific thread after reload.

## Anti-goals

- A token stored in plaintext, echoed in a list, logged, or rendered after boot.
- A GET that consumes or previews an invite (link scanners must not).
- Accepting without an explicit click.
- A gating check that can be bypassed by an old client, a direct API call, or a socket.
- A race that burns an invite without creating a connection.
- Any user-controlled string rendered as HTML.

## Constraints

- MongoDB is standalone: no transactions. Accept must be one conditional `findOneAndUpdate`, then an idempotent connection upsert.
- Bearer JWT in localStorage; no cookies, so classic CSRF is not the primary risk, but state-changing endpoints are still POST.
- Single-origin Express deployment and split Vercel + Render deployment must both serve `/invite/*`.
- The existing 63-check browser suite must be updated, not weakened.
- CSP: `script-src 'self'`, `style-src 'self' 'unsafe-inline'`, `img-src 'self' data: https:`, `frame-ancestors 'none'`.

## Data model

`backend/models/Invite.js`

| Field | Type | Notes |
|---|---|---|
| `tokenHash` | String, required, unique, `select: false` | SHA-256 hex of the raw token; raw never stored, never projected by accident |
| `creatorId` | ObjectId ref User, required, index | |
| `expiresAt` | Date, required, index, TTL `expireAfterSeconds: 0` | default now + 7 days; every query still filters `expiresAt > now` because TTL deletion lags up to 60s |
| `usedAt` | Date, default null | |
| `usedBy` | ObjectId ref User, default null | |
| `revokedAt` | Date, default null | |
| `createdAt` | Date, default Date.now | |

`backend/models/Connection.js`

| Field | Type | Notes |
|---|---|---|
| `a`, `b` | ObjectId ref User, required | sorted by `String(id)` ascending |
| `createdAt` | Date, default Date.now | |

Indexes: `{ a: 1, b: 1 }` unique; `{ b: 1 }` for the reverse lookup. No TTL — used/expired invites stay for audit; a periodic cleanup can be added later.

## API

All routes in the existing `/api` router; `apiLimiter` applies. Dedicated limiters: create 10/hour/user + max 10 active; preview 60/min/IP; accept 30/15 min/user. A `Content-Length` guard rejects invite bodies over 2 KB. Every invite response is `Cache-Control: no-store` and `X-Robots-Tag: noindex, nofollow`.

| Route | Auth | Request | Response |
|---|---|---|---|
| `POST /api/invites` | yes | — | `201 { invite: { id, token, expiresAt } }` — the only response with the raw token. 429/400 if 20 active. |
| `POST /api/invites/preview` | optional | `{ token }` | `200 { state: 'ok', inviter: { username, avatar }, expiresAt }`; when authenticated, adds `inviter.id` and `state: 'connected' \| 'self'`; any invalid/expired/used/revoked/deleted-inviter → **410** `{ state: 'invalid' }` (one shape) |
| `POST /api/invites/accept` | yes | `{ token }` | `200 { peer: { id, username, avatar, hasKey } }`; self → 400; used by another → 410 `{ state: 'invalid' }`; used by me → 200 (idempotent, re-upserts connection) |
| `GET /api/invites` | yes | — | `200 { invites: [{ id, createdAt, expiresAt, usedAt, usedBy, revokedAt }] }` — never a token |
| `DELETE /api/invites/:id` | yes | — | `200`; creator-scoped, else 404 |
| `GET /api/users/:id` | yes | — | gated: self or connected/grandfathered, else 403 |
| `GET /api/users` | — | — | removed (404) |
| `GET /api/messages/:userId` | yes | — | gated; 403 for strangers |
| `POST /api/messages/:userId` | yes | — | gated; 403 before any key/fingerprint response |
| socket `typing` | yes | `{ to }` | gated via `canAccessPeer`, result cached per socket+peer for ~5s |

Token: 32 random bytes, base64url (`^[A-Za-z0-9_-]{43}$`), hashed with SHA-256. The client builds the shareable URL from `window.location.origin`; the server never returns an absolute URL and never reads `Host`.

### Atomic accept (standalone Mongo)

```
claimed = Invite.findOneAndUpdate(
  { tokenHash, usedAt: null, revokedAt: null, expiresAt: { $gt: now }, creatorId: { $ne: me } },
  { $set: { usedAt: now, usedBy: me } },
  { new: true }
)
if (!claimed) {
  existing = Invite.findOne({ tokenHash })
  if (existing?.usedBy == me) { upsert connection; return 200 }   // crash recovery / double click
  return 410
}
Connection.updateOne({ a: lo, b: hi }, { $setOnInsert: { createdAt: now } }, { upsert: true })
// E11000 => treat as success
```

This closes the race and the crash window. `findOneAndUpdate` is atomic on a standalone node.

### Access gating

`backend/utils/access.js` exports `canAccessPeer(me, peerId)` returning `ok | self | not-connected | invalid`.

Order: validate ObjectId → self → `Connection.exists({a:lo,b:hi})` → `Message.exists` for the pair (grandfathering). Callers map:
- `send`: 403 before key/activeKey/keyId checks (no key oracle).
- `getThread`, `getUser`: 403.
- self `getUser`: allowed; self `send`: existing 400.
- nonexistent user: keep 404.

### Conversations list

`listConversations` stays message-driven, then merges connection-only peers with `lastAt = connection.createdAt`, `unread: 0`, `peerHasKey` from the user. This makes an accepted-but-empty thread appear immediately and after reload. Keep `.conv-row`, `.conv-name`, `.badge`.

`deleteAccount` also deletes invites created by the user and connections on either side.

## Frontend

### Boot and token handling

- `src/lib/invite.js`: `captureInvite()` reads `/invite/<token>` before React mounts, stores it in `sessionStorage` (`cipher:invite`), and `history.replaceState(null, '', '/')`. `pageshow` with `persisted` strips the path again. All storage access in try/catch. Validate the token shape client-side.
- `main.jsx` calls `captureInvite()` next to `initTheme()` and passes the token to `App`. The URL is never the source of truth after boot.
- Logout does not clear the invite key.
- No `next`/`returnTo` parameter; the post-accept destination is the peer returned by the server.

### Gate / states

`App` phases: `boot`, `auth` (invite banner), `preview`, `ready`, `connected`, `self`, `used`, `invalid`, `accepting`, `accept-error`, `load-error`.

- Unauthenticated + token → Login/Signup with a banner “You've been invited to a private conversation.”
- Authenticated + token → full-page `InviteScreen` inside `ChatProvider` (so it can `openPeer`/`refreshConversations`).
- Accept = explicit button. On success: forget token, refresh conversations, open peer, focus the chat header.
- Already connected → “Open conversation”; self → explanation; used by inviter only; invalid/expired/revoked share one message.
- Wrong account: show “Signed in as X · Sign out” and preserve the token.
- No auto-accept, no retry loops; explicit `Try again` on network error.

### Sidebar

- Remove the search field and `api.searchUsers`.
- Add an “Invite someone” row above the conversation list (not a `.conv-row`).
- Replace search with a local filter over loaded conversations (`input[name="filter-conversations"]`, `aria-label="Filter conversations"`).
- Empty state keeps the words “No conversations” and adds “Invite someone” CTA.
- Invite dialog: create once, show the link in `input[name="invite-link"]` with Copy, expiry, single-use warning, active invites list with Revoke. The raw link is never recoverable after closing.
- Existing hooks preserved: `.sidebar`, `.chip-e2ee`, `.list-empty`, `.conv-list`, `.conv-row`, `.conv-name`, `.badge`, Settings/Log out/theme aria labels.

### Accept screen

Warm editorial card, states and copy per the UX spec: ready, connected, self, used, invalid, error, loading. Focus the heading after auth; announce acceptance via an sr-only live region; never display the token.

## Deployment

- `frontend/vercel.json`: add `"rewrites": [{ "source": "/invite/(.*)", "destination": "/index.html" }]`; existing headers already cover it.
- Express catch-all already serves `/invite/*` when `frontend/dist` exists; Vite dev falls back by default.
- Ship backend first; an old SPA gets 404 on `/api/users` and degrades to an empty filter.

## Security controls

- Raw token only in the create response and the copy field; hash at rest; no token in lists, logs, titles, analytics, or after boot.
- Preview/accept are POST; no GET side effects; accept is click-only; **no `next`/`returnTo` parameter exists at all**, so there is no open-redirect surface.
- `Referrer-Policy: no-referrer` (Vercel + helmet); token stripped with `replaceState`; `Cache-Control: no-store` on preview, accept and invite create responses.
- Single-use atomic claim + idempotent recovery; unique connection index; E11000 treated as success.
- 32-byte tokens; tight rate limits (create 10/hour + max 10 active, preview 60/min/IP, accept 30/15min/user); generic 410 for every invalid state; bodies over 2 KB rejected.
- 403 gating before key checks; socket typing gated (30s per-socket cache); search endpoint removed; `getUser` gated. No Origin/Sec-Fetch enforcement: the SPA and API are legitimately cross-origin on Vercel/Render, the token is a Bearer header (not a cookie), and CORS is pinned, so an Origin check would break the supported deployment without adding real CSRF protection.
- XSS: React text nodes only; username regex; no `dangerouslySetInnerHTML`; token regex-validated (`^[A-Za-z0-9_-]{43}$`); CSP unchanged; `X-Frame-Options: DENY` set explicitly.
- Avatar hardening (follow-up to F18): `sanitizeAvatar` must return the parsed `url.href` (not the raw string), allow only `https:`, and reject `url.username`/`url.password`; render with `referrerPolicy="no-referrer"`. This closes quote/attribute injection into any non-React sink, credential-spoofed hosts, and Referer leakage to a third-party avatar host.
- Invite token is a bearer capability: short expiry, single use, revoke, no token in lists/DOM after boot. Anyone with the link can accept; binding to an email/username is out of scope.
- Account deletion cascades invites/connections.

## Tests

Backend:
- `invites.test.js`: create, hash-at-rest, list without token, preview valid/invalid/expired/revoked/used, accept, self, revoke, connection created, conversations union, delete cascade.
- `invite-security.test.js`: concurrent accept race (one winner), idempotent re-accept, gating matrix (stranger/connected/grandfathered), IDOR, 403 vs 404, rate limits, malformed/hostile tokens, no email/id in preview, no token in list/logs, host header ignored, XSS payloads in token/username/avatar, `Cache-Control: no-store`, Origin mismatch rejected.
- Rewrite `users`, `messages`, `sockets`, `account-security` helpers; update `smoke.js` to accept an invite before messaging.

Browser E2E:
- Replace search discovery with: alice creates invite → bob opens `/invite/<token>` logged out → signs up → accept → thread opens; token gone from the URL; used/revoked states; no XSS execution; no console errors.
- Keep the rest (send, dossier, typing, read receipts, reload, settings, theme, responsive, contrast, reduced motion).

### P0 security gate before shipping

1. Raw token appears only in the create response; DB stores `sha256(token)`; no list/preview/accept/revoke response contains the raw token or hash.
2. Preview leaks only `username`, `avatar`, `expiresAt` (and `id` only to an authenticated participant); no email, user id for anonymous callers, invite id, or hash.
3. Invalid, expired, used, revoked and deleted-inviter all return the same status and body (410).
4. Concurrent accept → exactly one success, one Connection row; re-accept by the winner is idempotent.
5. Self-accept rejected with no state change.
6. Stranger send/thread/profile/socket typing blocked before accept; allowed after; grandfathered pairs allowed.
7. Revoke/list/accept IDOR returns 404/410 and changes nothing.
8. Host headers cannot influence any invite URL (server returns no URL at all).
9. No `next`/`returnTo` surface exists; the app never navigates to a supplied URL.
10. XSS matrix passes for username, avatar, token, error text and peer username (`window.__xss === 0`, no injected `script/img/iframe/svg`, avatar src is normalised `https:` with no handler attributes).
11. Token stripped from the URL before React renders; absent from `Referer`, `localStorage`, `document.title`, resource URLs and the DOM after boot.
12. Malformed/oversized token and a 96 KB body fail closed with JSON 4xx and no 5xx.
13. `Cache-Control: no-store` on preview/accept; CSP and `Referrer-Policy: no-referrer` present on the landing.
14. Account deletion removes the user's invites and connections; preview/accept then return the generic invalid state.

## Build split

0. Foundation (sequential): `Invite`/`Connection` models, `utils/access.js`, `lib/api.js` invite methods, test helpers. No behaviour change.
1. Backend enforcement (one writer): routes, invites controller, gating, conversations union, delete cascade, typing gate. Must be atomic.
2. Backend tests (parallel, disjoint files): rewrite users/messages/sockets/account-security; add invites + security suites; smoke.
3. Frontend flow (two writers, disjoint): (a) boot/App/InviteScreen/Login-Signup banner/ChatContext; (b) Sidebar filter + InviteDialog.
4. Browser suite rewrite + full run + XSS probes (single owner, last).

## Rollout

- No migration required (grandfathering by historical messages). Existing threads continue.
- Deploy backend, then SPA.
- Verify `/invite/*` on a Vercel preview; neither local suite can catch the rewrite.
- PRODUCT.md: state that messaging is invite-only, existing threads are grandfathered, and invite links are bearer capabilities that can be forwarded.
