# Cipher — project handoff

**Read this first in the next session.** Current state, deployments, test commands, and the next feature plan. Last updated 2026-12-03.

- Repo: `/home/zen/Work/cipher`
- Branch: `main`
- Last commit: `33baa21 fix: push profile changes to connected peers`
- Working tree: clean
- Remote: `https://github.com/zenXD45/cipher`
- CI: green on `33baa21`

## What Cipher is

A quiet, invite-only, end-to-end encrypted chat.

- Messages are sealed in the browser with a per-message AES-256-GCM key.
- The content key is wrapped with RSA-OAEP for the sender and recipient.
- The server stores ciphertext only; it sees metadata (who, when, size), usernames, emails, avatars, and the invite/connection graph.
- New messages are AES-GCM authenticated with AAD binding sender, recipient, key id, and a nonce. Legacy messages without a nonce are not sender-bound.
- One browser = one identity. There is no multi-device sync.
- Invite-only: no directory, no global search. A one-time link creates a mutual connection on accept.
- Existing conversations from before invite-only mode are grandfathered.

## Shipped

| Commit | What |
|---|---|
| `9f246c6` | Invite-only messaging, security hardening F1–F20, Tailwind v4 + shadcn UI, 98 backend/102 browser tests |
| `04eb7b8` | GitHub Actions CI: backend + smoke + audit, frontend lint/build, browser E2E |
| `84f2880` | Cloudflare `_headers` and invite rewrite attempt |
| `190e71d` | Removed the `_redirects` rule that looped against Cloudflare's SPA fallback |
| `33baa21` | Live profile propagation: `profile:update` to connected peers; avatar/username updates in open threads; 99 backend/104 browser tests |

### Security work already done

- Auth: no hangs, timing-safe login, Google `email_verified` + no auto-link, avatar `https:` normalized (credentials rejected), constant-time-ish patches.
- Sessions: `tokenVersion`; logout/password change revoke; socket + HTTP checks.
- Sockets: DB check on connect, typing gated by connection, 15/s rate limit.
- Invites: 32-byte tokens, SHA-256 at rest (`select:false`), single-use atomic claim, idempotent connection upsert, 7-day TTL, revoke, 10 active, rate limits, no-store/noindex, 2 KB bodies including chunked.
- Access: `canAccessPeer` (connection or historic message) on send/thread/profile/typing; search removed; 403 before key checks.
- E2EE: AAD + nonce, legacy fallback, tamper fails closed.
- Headers: CSP, `X-Frame-Options: DENY`, HSTS, no-referrer, permissions policy.
- Account deletion cascades invites/connections/messages.
- XSS/IDOR/race/rate-limit tests in `backend/tests/invite-security.test.js`.

Full audit and residual risks:
`/home/zen/Documents/obsidian-vault/Cipher Security Audit/Cipher Security Audit.md`
Tracker: `/home/zen/Documents/obsidian-vault/Cipher Security Audit/TODO.md`

## Live deployment

Fill in the actual URLs here so the next session doesn't guess:

```
Frontend (Cloudflare Worker): https://cipher.<subdomain>.workers.dev
API (Render):                 https://<render-service>.onrender.com
Atlas:                        <cluster host> / database cipher
```

Current architecture:

```
Browser → Cloudflare Worker static assets (SPA)
        → Render (Express + Socket.IO, cipher-api)
        → MongoDB Atlas M0
```

Important deployment facts:

- Cloudflare deployed as a **Worker with static assets**, not a Pages project. `not_found_handling: "single-page-application"` serves `index.html` for `/invite/*`.
- **Do not add `frontend/public/_redirects`.** It loops against the SPA fallback. The file was removed in `190e71d`.
- `frontend/public/_headers` supplies CSP/HSTS/XFO. It currently allows API/socket hosts under `https://*.onrender.com` and `wss://*.onrender.com`; update `connect-src` if the API gets a custom domain.
- Cloudflare env: `VITE_API_URL=https://<api>.onrender.com`, `NODE_VERSION=22` (the build has run on Node 24 too; both work).
- Render env: `MONGODB_URL`, generated `JWT_SECRET`, `NODE_ENV=production`, and `FRONTEND_URL` = the exact Worker origin, no trailing slash.
- Changing `VITE_API_URL` requires a Cloudflare rebuild, not just a restart.
- Render free instances sleep; first request can take 30–50 s.
- Atlas free plan + Render free has no fixed egress IP; the network access is likely `0.0.0.0/0`. Use a strong unique password. **Rotate the Atlas password if the old cluster was ever used before the logging fix.**
- `frontend/vercel.json` remains as the Vercel alternative; Cloudflare ignores it.

## Verification commands

Prerequisites: MongoDB on `127.0.0.1:27017`, Chrome for Testing at `~/.cache/puppeteer/chrome/...` or `CHROMIUM_PATH`, port `5001` free for the browser suite.

```sh
cd backend
TEST_MONGODB_URL=mongodb://127.0.0.1:27017/cipher_test npm test   # 99 tests, sequential
TEST_MONGODB_URL=mongodb://127.0.0.1:27017/cipher_smoke npm run smoke  # 10 checks

cd ../frontend
npm run lint
npm run build

cd ../backend
npm run browser:test   # 104 checks, builds/serves dist on 5001
```

CI: `.github/workflows/ci.yml` runs those three jobs on every push/PR. The browser job installs `puppeteer@24.43.1` Chrome.

## Repo map for the next features

| Area | Files |
|---|---|
| Invite/connection | `backend/models/{Invite,Connection}.js`, `backend/controllers/invites.controller.js`, `backend/utils/{invite,access}.js` |
| Access gating | `backend/controllers/messages.controller.js`, `users.controller.js`, `sockets/index.js`, `utils/access.js` |
| Message crypto | `frontend/src/lib/crypto.js`, `backend/models/Message.js`, `messages.controller.js` |
| Auth/session | `backend/controllers/auth.controller.js`, `utils/token.js`, `middleware/auth.js`, `models/User.js` |
| Invite UI | `frontend/src/App.jsx`, `pages/InviteScreen.jsx`, `components/InviteDialog.jsx`, `lib/invite.js` |
| Chat UI/state | `frontend/src/context/ChatContext.jsx`, `components/{Sidebar,ChatWindow,Avatar,ProfileModal}.jsx` |
| Design docs | `docs/superpowers/specs/2026-12-03-*.md` |
| Deployment | `render.yaml`, `frontend/public/_headers`, `frontend/vercel.json`, `README.md` |

## Known limitations / residual risks

- Invite links are bearer capabilities; forwarding is possible. Revoke only stops future accepts.
- **No block/remove after accept** — this is the next safety feature.
- No email verification, password reset, or account recovery. Losing the password loses the account.
- One browser = one identity; no multi-device sync or key recovery.
- Key rotation does not emit `profile:update` yet; an open thread can hold a stale public key until reopened. The event path already exists; wire `PUT /api/auth/keys`.
- No key verification UI; TOFU only. A malicious server could serve a substituted key.
- Legacy messages (pre-AAD) are not sender-bound.
- JWT in `localStorage`; XSS = full account theft. CSP mitigates.
- Avatar hosts can see the viewer's IP; `no-referrer` only hides the referrer.
- Rate limiters are in-memory and per Render instance.
- Invite TTL deletion lags up to 60s; queries always filter `expiresAt > now`.
- No attachments, push notifications, disappearing messages, message deletion, or groups.
- Frontend dev-only `socket.io-client`/`ws` advisories remain; not in the production browser bundle.

## Next feature plan

Do **Wave 1** in parallel. Do **Wave 2** after Wave 1. Do **Wave 3** only after its design/crypto decisions are settled. Keep one writer per shared file; never parallelize two agents inside `messages.controller.js`, `Message.js`, `crypto.js`, or the crypto/access utils.

### Wave 1 — parallel, independent

| Agent | Feature | Scope | Required tests |
|---|---|---|---|
| A | **Block / remove connection** | Decide block vs remove semantics; add block state that overrides grandfathering; stop send/thread/profile/typing; hide/archive thread; unblock; UI in header/settings | Third user/platform IDOR; blocked send/thread/profile/typing 403; block overrides historic messages; unblock restores; blocked invite accept; browser block/unblock |
| B | **Key-change warning + verification + rotation propagation** | Safety number (sorted fingerprints); persist last-seen peer fingerprint; warn on `profile:update` key mismatch; explicit verify flow; emit `profile:update` from `PUT /auth/keys` | Rotation emits to connected peers; open thread updates key; warning shown before send; verify/safety-number unit test; stranger gets nothing; browser warning |
| C | **Invite history + read/typing toggles** | Invite list statuses in dialog; `User.settings` for receipts/typing; server honors both; UI toggles | Status accuracy; revoke; toggles persisted; no read receipt event when disabled; no typing relay when disabled; IDOR |
| D | **Push notifications** | `PushSubscription` model; VAPID; `web-push`; service worker; subscribe/unsubscribe; generic payload only; cleanup 404/410; settings toggle | Subscription auth/IDOR; payload contains no message content; invalid endpoint cleanup; unsubscribe; service worker/CSP; browser permission path |
| E | **Contact nicknames** | Local alias map per account (`cipher:aliases`), sidebar/header/filter display; never sent to server | Persistence; server never receives alias; alias used in filter; XSS-safe; browser test |

Every agent must run its feature tests, `npm run lint`, production build, and report. The coordinator runs `npm test` (all), `npm run smoke`, and `npm run browser:test` after merging.

### Wave 2 — after Wave 1

| Agent | Feature | Dependency / decision |
|---|---|---|
| F | **Disappearing messages + delete for both** | Message `expiresAt`, conversation setting, TTL cleanup, tombstone UI, delete-for-both authorization. Must land before attachments. |
| G | **Encrypted attachments** | Needs a blob store. Render disk is ephemeral: use **Cloudflare R2** or S3. Client AES-GCM encrypts the file, uploads ciphertext, wraps the file key for both participants, signed download, size/type limits, no plaintext. Needs R2/S3 credentials. |
| H | **Security/audit view** | Optional: show invite history, new-device/key-change events. After block state exists. |

### Wave 3 — design first, no parallel with crypto

| Feature | Required decision |
|---|---|
| **Multi-device key recovery** | Recovery phrase vs device pairing vs encrypted key backup. New device/key model, migration, message decryption across devices, revocation. |
| **Group chats** | Sender-key or MLS design, member add/remove rekeying, message/conversation schema, invite flow. Large. |

## Decisions needed

1. **Attachments:** Cloudflare R2 (recommended; already on Cloudflare) or S3? Do you have R2 credentials?
2. **Block semantics:** block only, remove only, or both? Does remove delete history or hide it? Does block prevent future invites from that account?
3. **Multi-device:** recovery phrase, device pairing, or encrypted backup? Recommend a recovery phrase + encrypted backup before groups.
4. **Groups:** defer until after the one-to-one trust features (verification, block, recovery).
5. **Push:** generate VAPID keys; decide whether notifications include only “New sealed message” (recommended) or a generic sender name.

## Open operational tasks

- Rotate the Atlas password if the cluster predates the log fix.
- Verify Cloudflare `_headers` with `curl -I https://<worker-url>/` and `/invite/test`.
- Verify Atlas indexes: `Invite.tokenHash` unique, `Invite.expiresAt` TTL, `Connection.{a,b}` unique.
- Publish the LinkedIn post when ready (draft was prepared, not posted from this session). Put the live link in the first comment.
- Update this file with the real Worker/Render URLs.

## Next-session prompt

Paste this to start:

> Read `HANDOFF.md` first. Start Wave 1 A–E with parallel subagents, one writer per scope, each with the listed tests. Do not start Wave 3. Run the full backend suite, smoke, lint/build, and browser E2E after merging. Report any security caveat instead of hiding it.

## Ground rules

- No feature ships without its tests; never weaken an existing assertion.
- No user-controlled string in HTML; React text nodes only.
- No token, plaintext, or key material in logs, errors, lists, or analytics.
- Every new write endpoint needs auth, authorization, validation, and a rate/body cap.
- Crypto/multi-device/group changes require a design doc and a security review before code.
- Commit in atomic slices; run CI; don’t leave a dirty tree.
