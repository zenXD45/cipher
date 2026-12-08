# Cipher

An invite-only chat app with end-to-end encryption in the browser. Messages are sealed
with AES-256-GCM content keys wrapped by RSA-OAEP, once per certified device of each
participant. The server stores opaque ciphertext blobs and never sees a plaintext message.

## Running

Requirements: Node 22+, MongoDB 6+ (or 7.x, tested against 7.0.14).

```sh
# 1. Start MongoDB (any local instance):
mongod --dbpath ./data --fork --logpath ./data/mongod.log --port 27017
mkdir -p data

# 2. Backend (defaults to mongodb://127.0.0.1:27017/cipher)
cd backend && cp .env.example .env && npm install && npm run dev

# 3. Frontend
cd frontend && npm install && npm run dev   # http://localhost:5173
```

## Devices and identity

Each browser is its own device with a message key (RSA-OAEP) and a signing key
(ECDSA P-256). The account also has a long-term identity (MSK/SSK/USK) that
contacts verify once.

- **Add a device** — sign in on the new browser, then open Devices on an
  existing certified device and approve it by comparing the 7-emoji code shown
  on both screens. The identity bundle moves over an ECDH channel the server
  cannot read. The new device decrypts messages sent from approval onward; old
  messages stay sealed to the devices that already had them.
- **Limits** — 10 certified and 3 pending devices per account. A pending device
  cannot send, receive copies, or fetch threads until approved.
- **Revoke** — a device stops receiving new messages immediately; the server
  also rejects its signed writes. Revocation does not take back identity keys
  the device already holds, so a suspected compromise needs identity reset.
- **Reset identity** — requires a fresh password or Google re-authentication and
  gives the account a new identity. Contacts see a key-change warning and must
  re-verify. There is no recovery phrase or key backup: losing every certified
  device leaves reset as the only path.
- `PUT /api/auth/keys` was removed and returns `410`. Legacy accounts migrate
  on first load by proving possession of their existing key; a fresh account
  uses the one-time token issued at signup. New messages use the v2 multi-device
  envelope, while legacy messages remain readable and are labelled as not
  sender-authenticated.

## Deploying

Split hosting: API on **Render**, SPA on a **Cloudflare Worker** (or Vercel),
database on **MongoDB Atlas (M0)**.

1. **Atlas** — create an M0 cluster, a database user, and Network Access.
   Render’s free plan does not publish fixed egress IPs, so either allow
   `0.0.0.0/0` with a strong unique password or allowlist Render’s static
   egress IPs if your plan provides them. Copy the SRV string:
   `mongodb+srv://user:pass@cluster0.xxxxx.mongodb.net/cipher?retryWrites=true&w=majority`
   URL-encode special characters in the password (`@` → `%40`, etc.).
2. **Render** — New → Blueprint → this repo (`render.yaml` at the root).
   Set `MONGODB_URL` and `SENTRY_DSN`; `JWT_SECRET` is generated. Health
   check: `/health`. Optional Google re-authentication (for identity reset and
   account deletion) also needs `GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_SECRET`
   (set both or neither).
3. **Cloudflare Worker (static assets)** — the SPA is deployed as a Worker
   serving `frontend/dist`, configured by `frontend/wrangler.jsonc` (assets
   directory `./dist`, `not_found_handling: single-page-application`).
   Either connect the repo as a Worker with **Root directory `frontend`**,
   build command `npm run build`, deploy command `npx wrangler deploy`, or
   deploy from a checkout with `cd frontend && npm run deploy` (pinned
   `wrangler@4.171.1`; run `npx wrangler login` or set
   `CLOUDFLARE_API_TOKEN` first). Build-time env:
   - `VITE_API_URL=https://<api>.onrender.com` (no trailing slash; baked
     in at build time)
   - `VITE_GOOGLE_CLIENT_ID` — optional; same client ID as the API's
     `GOOGLE_CLIENT_ID`, required for Google re-auth
   - `VITE_SENTRY_DSN` — Sentry **Cipher Web** project DSN
   - `VITE_SENTRY_ENVIRONMENT=production`
   - `VITE_SENTRY_TRACES_SAMPLE_RATE=0.1`
   - `SENTRY_AUTH_TOKEN` — optional; uploads hidden source maps for
     readable production stack traces
   - `NODE_VERSION=22` (required by the shadcn/`cn` toolchain)

   `frontend/public/_headers` supplies the CSP and security headers and is
   copied into `dist` by Vite. The SPA fallback already serves `index.html`
   for `/invite/*`; do **not** add a `_redirects` rule to `/index.html`,
   because Cloudflare detects it as an infinite loop against
   `not_found_handling: single-page-application`.
4. **Wire CORS** — set `FRONTEND_URL` on Render to the exact Worker origin
   (`https://<worker>.<account>.workers.dev` or your custom domain, no
   trailing slash) and Restart. It is the allowlist for HTTP and WebSocket
   origins; only that one origin is accepted.
5. **Test** — open the Worker URL, sign up two accounts in separate
   browsers, create an invite, accept it, send a message. Then open
   `/invite/<token>` directly to verify the SPA fallback.

**Vercel alternative:** import the repo with Root Directory `frontend`;
`frontend/vercel.json` already supplies the build and headers. Set
`VITE_API_URL` the same way and use the Vercel production origin in
`FRONTEND_URL`.

Notes:

- **Multi-device rollout order:** deploy the API first, then the frontend
  build immediately in the same window. The API returns `410` for the removed
  `PUT /api/auth/keys`, and the pending-device gate means an old frontend
  cannot complete a new signup. Existing sessions keep working during the
  window.
- Render free instances sleep after ~15 min idle; the first request wakes
  them (30–50 s). Socket.IO reconnects on its own.
- Workers preview URLs and Vercel preview URLs are not allowlisted — only the
  production origin can call the API.
- If you use a custom API domain, update the `connect-src` in
  `frontend/public/_headers` (it currently allows `*.onrender.com`).
- Single-origin alternative: `cd frontend && npm run build`, deploy only
  Render, and the backend serves `frontend/dist` (no CORS, no
  `VITE_API_URL`).

### Push notifications (optional)

Push is off unless all three VAPID values are set on the API:

- `VAPID_PUBLIC_KEY` — public application server key
- `VAPID_PRIVATE_KEY` — private application server key (keep secret)
- `VAPID_SUBJECT` — contact URI, e.g. `mailto:admin@example.com`

Generate a pair once with `cd backend && npx web-push generate-vapid-keys`
and set the three variables on Render (or in `backend/.env` locally). Never
commit real keys. With any value missing the API reports push as disabled
and the app keeps the Notifications toggle off.

Notifications are intentionally generic (“Cipher — New sealed message”).
The service worker is served from `frontend/public/sw.js`; redeploy the
frontend (Cloudflare Worker/Vercel) after changing it. Notification permission
is requested only when the user turns the toggle on in Settings.

### Google re-auth (optional)

Set the same OAuth client ID in both places:

- API: `GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_SECRET` (both or neither)
- Frontend build: `VITE_GOOGLE_CLIENT_ID`

Sign-in is password-based. Google accounts use a fresh Google re-authentication
to reset the identity or delete the account. Without these values, password
accounts still work and the Google re-auth button is not shown.

### Error monitoring (Sentry, optional)

Two Sentry projects in `hornet-vf`:

- **Cipher API** (`cipher-api`, Node) — set `SENTRY_DSN` on Render, plus
  `SENTRY_WEB_DSN` (the Cipher Web DSN) so `/api/sentry-tunnel` can forward
  browser events. Optional: `SENTRY_ENVIRONMENT`,
  `SENTRY_TRACES_SAMPLE_RATE`, `SENTRY_RELEASE`.
- **Cipher Web** (`cipher-web`, React) — set `VITE_SENTRY_DSN` at Cloudflare
  build time. Optional: `VITE_SENTRY_ENVIRONMENT`,
  `VITE_SENTRY_TRACES_SAMPLE_RATE`, `VITE_SENTRY_RELEASE`.

Browser events go to `POST /api/sentry-tunnel` instead of Sentry directly,
because ad blockers (uBlock, Helium) drop direct Sentry ingest. The API only
forwards envelopes whose DSN is in `SENTRY_WEB_DSN`; it is rate-limited and
never an open proxy. The browser sends no cookies or auth headers with
tunnel requests.

Without a DSN the SDK is not initialized and nothing is sent; the test suite
and CI stay offline. To upload source maps, create a Sentry org token with
`Project: Read & Write` and `Release: Admin`, then add it as
`SENTRY_AUTH_TOKEN` to the Cloudflare build environment. The Vite plugin is
skipped when the token is absent, so local builds still work.

Crash reports include stack traces, breadcrumbs, and traces. Request bodies,
headers, cookies, query strings, user identity, and stack-frame variables are
scrubbed before sending, and Session Replay is deliberately not enabled
because the DOM can contain decrypted messages. CSP allows Sentry ingest.

## Tests

```sh
cd backend && npm test          # unit + API tests (uses a local MongoDB test database)
cd backend && npm run smoke     # end-to-end smoke against a running server
cd backend && npm run browser:test  # full browser E2E (Chromium)
cd backend && node scripts/browser-multidevice.js  # pairing, revocation, reset E2E
cd frontend && npm test         # crypto and signing unit tests
```

CI runs the backend suite, smoke, production dependency audit, frontend
unit/lint/build, and both browser suites on every push and pull request
(`.github/workflows/ci.yml`). The browser job starts MongoDB and installs
Chrome for Testing; no local Chrome setup is needed in CI.

## Trust model

- Content keys are generated per message and never transmitted; AES-GCM keys live only
  inside the browser's WebCrypto context.
- The server holds no private keys and stores ciphertext only. A v2 message carries
  one wrapped copy per certified device of the sender and recipient.
- New messages are AES-GCM-authenticated with additional data binding the sender, recipient,
  recipient device, and a random per-message nonce; the sender's device also signs the whole
  message and carries an SSK-issued device certificate. Legacy messages without a nonce are
  readable but not sender-bound.
- Each account has an identity (MSK/SSK/USK, ECDSA P-256) that contacts verify. Each browser
  has its own RSA-OAEP message key and ECDSA signing key in IndexedDB. Any certified device
  can approve a new one; the identity bundle is transferred over pairing ECDH, never to the
  server. A device the user has not approved is pending and gets no message copies or
  ciphertext.
- Devices, the signature chain, and the signed device list are verified on read and before
  send. Device names and last-seen times are server metadata, not proof of identity.
- Crash reports go to Sentry with request bodies, headers, cookies, query
  strings, user identity, stack-frame locals, and replay disabled. The
  decrypting browser still holds the only copy of the private key.
- No forward secrecy: message keys are static. Device RSA keys wrap per-message keys, so a
  compromised device key plus stored ciphertext can decrypt that device's copies.
  Directionality, readability and honesty about crypto state are the point — not rolling
  session keys.