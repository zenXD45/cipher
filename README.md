# Cipher

An invite-only chat app with end-to-end encryption in the browser. Messages are sealed
twice — once for the sender, once for the recipient — with AES-256-GCM content keys wrapped
by RSA-OAEP. The server stores opaque ciphertext blobs and never sees a plaintext message.

## Running

Requirements: Node 20+, MongoDB 6+ (or 7.x, tested against 7.0.14).

```sh
# 1. Start MongoDB (any local instance):
mongod --dbpath ./data --fork --logpath ./data/mongod.log --port 27017
mkdir -p data

# 2. Backend (defaults to mongodb://127.0.0.1:27017/cipher)
cd backend && cp .env.example .env && npm install && npm run dev

# 3. Frontend
cd frontend && npm install && npm run dev   # http://localhost:5173
```

## Deploying

Split hosting: API on **Render**, SPA on **Cloudflare Pages** (or Vercel),
database on **MongoDB Atlas (M0)**.

1. **Atlas** — create an M0 cluster, a database user, and Network Access.
   Render’s free plan does not publish fixed egress IPs, so either allow
   `0.0.0.0/0` with a strong unique password or allowlist Render’s static
   egress IPs if your plan provides them. Copy the SRV string:
   `mongodb+srv://user:pass@cluster0.xxxxx.mongodb.net/cipher?retryWrites=true&w=majority`
   URL-encode special characters in the password (`@` → `%40`, etc.).
2. **Render** — New → Blueprint → this repo (`render.yaml` at the root).
   Set `MONGODB_URL`; `JWT_SECRET` is generated. Health check: `/health`.
3. **Cloudflare Pages** — Workers & Pages → Create → Pages → Connect to
   Git. Select this repo, set **Root directory: `frontend`**, build
   command `npm run build`, output directory `dist`, and add:
   - `VITE_API_URL=https://<api>.onrender.com` (no trailing slash; baked
     in at build time)
   - `NODE_VERSION=22` (required by the shadcn/`cn` toolchain)

   `frontend/public/_headers` supplies the CSP and security headers and is
   copied into `dist` by Vite. The SPA fallback already serves `index.html`
   for `/invite/*`; do **not** add a `_redirects` rule to `/index.html`,
   because Cloudflare detects it as an infinite loop against
   `not_found_handling: single-page-application`.
4. **Wire CORS** — set `FRONTEND_URL` on Render to the exact Pages origin
   (`https://<project>.pages.dev` or your custom domain, no trailing
   slash) and Restart. It is the allowlist for HTTP and WebSocket origins;
   only that one origin is accepted.
5. **Test** — open the Pages URL, sign up two accounts in separate
   browsers, create an invite, accept it, send a message. Then open
   `/invite/<token>` directly to verify the rewrite.

**Vercel alternative:** import the repo with Root Directory `frontend`;
`frontend/vercel.json` already supplies the build and headers. Set
`VITE_API_URL` the same way and use the Vercel production origin in
`FRONTEND_URL`.

Notes:

- Render free instances sleep after ~15 min idle; the first request wakes
  them (30–50 s). Socket.IO reconnects on its own.
- Cloudflare Pages preview and Vercel preview URLs are not allowlisted —
  only the production origin can call the API.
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
frontend (Cloudflare Pages/Vercel) after changing it. Notification permission
is requested only when the user turns the toggle on in Settings.

## Tests

```sh
cd backend && npm test          # unit + API tests (uses a local MongoDB test database)
cd backend && npm run smoke     # end-to-end smoke against a running server
cd backend && npm run browser:test  # full browser E2E (Chromium)
```

CI runs the backend suite, smoke, production dependency audit, frontend
lint/build, and the browser suite on every push and pull request
(`.github/workflows/ci.yml`). The browser job installs Chrome for Testing;
no local Chrome setup is needed in CI.

## Trust model

- Content keys are generated per message and never transmitted; AES-GCM keys live only
  inside the browser's WebCrypto context.
- The server holds no private keys and stores ciphertext only (`forSender`, `forRecipient`).
- New messages are AES-GCM-authenticated with additional data binding the sender, recipient,
  recipient key id and a random per-message nonce, so the server cannot silently re-attribute
  or alter a stored message. Legacy messages without a nonce are readable but not sender-bound.
- Each account holds an RSA-OAEP keypair in IndexedDB under `keyPair:<userId>`.
  A different browser/device is a different identity and shows
  "encrypted for a different device" instead of plaintext.
- No forward secrecy: message keys are static. Directionality, readability and honesty
  about crypto state are the point — not rolling session keys.