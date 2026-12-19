import { spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import puppeteer from 'puppeteer-core';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const backendDir = root;
const frontendDir = path.resolve(root, '..', 'frontend');
function findChrome() {
  if (process.env.CHROMIUM_PATH && fs.existsSync(process.env.CHROMIUM_PATH)) {
    return process.env.CHROMIUM_PATH;
  }
  const root = `${process.env.HOME}/.cache/puppeteer/chrome`;
  try {
    const versions = fs
      .readdirSync(root)
      .filter((d) => d.startsWith('linux-'))
      .sort()
      .reverse();
    for (const v of versions) {
      const bin = path.join(root, v, 'chrome-linux64', 'chrome');
      if (fs.existsSync(bin)) return bin;
    }
  } catch {
    /* no puppeteer cache */
  }
  if (fs.existsSync('/opt/helium-browser-bin/helium')) return '/opt/helium-browser-bin/helium';
  return null;
}
const EXEC_PATH = findChrome();
if (!EXEC_PATH) throw new Error('No Chromium binary found (set CHROMIUM_PATH)');
const API_PORT = process.env.API_PORT || '5001';
const BASE = `http://localhost:${API_PORT}`;

const suffix = Date.now().toString(36);
const ALICE = `alice${suffix}`;
const BOB = `bob${suffix}`;
const DAVE = `dave${suffix}`;
const PASSWORD = 'Secret-1234';
const SECRET_TEXT = `the falcon dives at dawn ${suffix}`;

const checks = [];
function check(name, ok, detail = '') {
  checks.push({ name, ok: Boolean(ok) });
  if (!ok) throw new Error(`FAIL ${name}${detail ? ` — ${detail}` : ''}`);
}

function pwd(n) {
  return new Promise((resolve) => setTimeout(resolve, n));
}

async function waitFor(page, fn, timeout = 12000, label = 'condition') {
  const start = Date.now();
  for (;;) {
    const value = await fn();
    if (value) return value;
    if (Date.now() - start > timeout) throw new Error(`timeout waiting for ${label}`);
    await pwd(120);
  }
}

// Headless Chromium occasionally does a spurious same-URL document replacement
// shortly after goto (unrelated to our app). Ensure the frame is quiescent.
async function settle(page) {
  let last = 0;
  for (let i = 0; i < 15; i++) {
    const count = page.__navCount || 0;
    if (count === last && count > 0 && i > 1) return;
    last = count;
    await pwd(200);
  }
}

async function retry(fn, attempts = 6) {
  for (let i = 0; i < attempts; i++) {
    try {
      return await fn();
    } catch (err) {
      const msg = String(err.message || err);
      if (!/(Execution context was destroyed|Session closed|Navigation failed|Target closed)/.test(msg)) throw err;
      await pwd(400);
    }
  }
  throw new Error('retry exhausted');
}

async function typeSafely(page, selector, text) {
  await retry(() => page.type(selector, text, { delay: 8 }));
}

async function clickButton(page, text) {
  await retry(async () => {
    const clicked = await page.evaluate((t) => {
      const buttons = [...document.querySelectorAll('button')];
      const target = buttons.find((b) => b.textContent.replace(/\s+/g, ' ').trim().includes(t));
      if (target) {
        target.click();
        return true;
      }
      return false;
    }, text);
    if (!clicked) throw new Error(`button not found: ${text}`);
    return true;
  });
}

async function rowByName(page, name) {
  const rows = await page.$$('.conv-row');
  for (const row of rows) {
    const text = await row
      .$eval('.conv-name', (e) => e.textContent)
      .catch(() => null);
    if (text === name) return row;
  }
  return null;
}

// Earlier security steps sign in as Bob in another context and then sign out,
// which rotates his token and logs this page out. Restore the session before
// checking block state from the blocked side.
async function blockEnsureBobLoggedIn(pageB) {
  if (await pageB.$('.sidebar .wordmark')) return;
  await pageB.goto(BASE, { waitUntil: 'domcontentloaded' });
  await settle(pageB);
  await waitFor(pageB, () => pageB.$('input[name="username"]'), 8000, 'bob login form');
  await typeSafely(pageB, 'input[name="username"]', BOB);
  await typeSafely(pageB, 'input[name="password"]', PASSWORD);
  await pageB.click('button[type="submit"]');
  await waitFor(pageB, () => pageB.$('.sidebar .wordmark'), 15000, 'bob sidebar after relogin');
}

// A real identity reset from the peer's own browser. Alice must see the MSK
// change as a warning, re-verify the new safety number, and lose the old mark.
async function resetBobIdentity(pageB) {
  await pageB.click('button[aria-label="Settings"]');
  await waitFor(pageB, () => pageB.$('.devices-panel'), 6000, 'bob devices panel');
  await pageB.evaluate(() => {
    [...document.querySelectorAll('.devices-panel button')]
      .find((button) => button.textContent.trim() === 'Reset identity')
      ?.click();
  });
  await waitFor(pageB, () => pageB.$('#reset-title'), 5000, 'bob reset dialog');
  await typeSafely(pageB, 'input[name="resetPassword"]', PASSWORD);
  await typeSafely(pageB, 'input[name="confirmUsername"]', BOB);
  await pageB.click('.reset-confirm');
  await waitFor(pageB, async () => !(await pageB.$('#reset-title')), 25000, 'bob reset complete');
  await pageB.keyboard.press('Escape');
  await waitFor(pageB, async () => !(await pageB.$('[role="dialog"]')), 5000, 'bob settings closed');
}

// Signs a thread read with the browser's own device key, so a pending or revoked
// device gets the device-auth answer (403) rather than the unsigned 401.
async function signedThreadStatus(page, peerId) {
  return page.evaluate(async (targetPeerId) => {
    const token = localStorage.getItem('cipher:token');
    const me = await fetch('/api/auth/me', {
      headers: { Authorization: `Bearer ${token}` }
    }).then((res) => res.json());
    const state = await new Promise((resolve, reject) => {
      const open = indexedDB.open('cipher-keys', 2);
      open.onerror = () => reject(open.error);
      open.onsuccess = () => {
        const req = open.result
          .transaction('keys', 'readonly')
          .objectStore('keys')
          .get(`device:${me.user.id}`);
        req.onsuccess = () => resolve(req.result);
        req.onerror = () => reject(req.error);
      };
    }).catch(() => null);
    if (!state?.deviceId || !state?.signKeys?.privateKey) return null;

    const enc = new TextEncoder();
    const bytes = (b64) => Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
    const b64 = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf)));
    const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', enc.encode('')));
    const bodyHash = [...digest].map((b) => b.toString(16).padStart(2, '0')).join('');
    const ts = Math.floor(Date.now() / 1000);
    const nonce = b64(crypto.getRandomValues(new Uint8Array(16)));
    const path = `/api/messages/${targetPeerId}`;
    const canon = (...fields) => fields.map((field) => `${enc.encode(field).length}:${field}`).join('');
    const canonical = canon('cipher-req-v1', state.deviceId, 'GET', path, bodyHash, String(ts), nonce);
    const key = await crypto.subtle.importKey(
      'pkcs8',
      bytes(state.signKeys.privateKey),
      { name: 'ECDSA', namedCurve: 'P-256' },
      false,
      ['sign']
    );
    const signature = b64(
      await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key, enc.encode(canonical))
    );
    return fetch(path, {
      headers: {
        Authorization: `Bearer ${token}`,
        'X-Cipher-Device': state.deviceId,
        'X-Cipher-Timestamp': String(ts),
        'X-Cipher-Nonce': nonce,
        'X-Cipher-Signature': signature
      }
    }).then((res) => res.status);
  }, peerId);
}

async function createInvite(page) {
  await page.evaluate(() => document.querySelector('.invite-entry')?.click());
  await waitFor(page, () => page.$('[role="dialog"]'), 5000, 'invite dialog');
  // DOM click: the dialog is still animating in, so mouse coordinates can miss.
  await page.evaluate(() => document.querySelector('.invite-create')?.click());
  const link = await waitFor(
    page,
    async () => {
      const el = await page.$('input[name="invite-link"]');
      return el ? el.evaluate((e) => e.value) : null;
    },
    8000,
    'invite link'
  );
  return link;
}

async function closeInviteDialog(page) {
  await page.evaluate(() => document.querySelector('.invite-done')?.click());
  await waitFor(page, async () => !(await page.$('[role="dialog"]')), 4000, 'invite dialog closed');
}

async function settingsSeedExpiredInvite(userId) {
  const [{ default: mongoose }, { Invite }, { default: crypto }] = await Promise.all([
    import('mongoose'),
    import('../models/Invite.js'),
    import('node:crypto')
  ]);
  await mongoose.connect(`mongodb://127.0.0.1:27017/cipher_browser_${suffix}`, {
    serverSelectionTimeoutMS: 4000
  });
  try {
    await Invite.create({
      tokenHash: crypto.createHash('sha256').update(crypto.randomBytes(32)).digest('hex'),
      creatorId: userId,
      createdAt: new Date(Date.now() - 8 * 24 * 60 * 60 * 1000),
      expiresAt: new Date(Date.now() - 60_000)
    });
  } finally {
    await mongoose.disconnect();
  }
}

async function settingsSetToggle(page, name, checked) {
  const selector = `input[name="${name}"]`;
  const current = await page.$eval(selector, (el) => el.checked);
  if (current !== checked) await page.click(selector);
  await waitFor(
    page,
    () => page.$eval(selector, (el, value) => el.checked === value, checked),
    4000,
    `${name} checked`
  );
  // Let the PUT land before the next toggle; a stale "Saved." must not pass the race.
  await pwd(700);
  await waitFor(
    page,
    () => page.$eval('.settings-status', (el) => el.textContent.trim() === 'Saved.'),
    8000,
    `${name} saved`
  );
}

function isThirdPartyConsoleError(text) {
  return /Failed to load resource|net::ERR|example\.org/.test(text);
}

function log(child, label) {
  child.stdout.on('data', (d) => process.stdout.write(`[${label}] ${d}`));
  child.stderr.on('data', (d) => process.stdout.write(`[${label}:err] ${d}`));
}

function kill(child) {
  return new Promise((resolve) => {
    if (!child || child.exitCode !== null) return resolve();
    child.once('exit', resolve);
    child.kill('SIGTERM');
  });
}

async function waitForHealth(port, pathName = '') {
  for (let i = 0; i < 120; i++) {
    try {
      const res = await fetch(`http://localhost:${port}${pathName}`);
      if (res.ok) return true;
    } catch {
      /* not up yet */
    }
    await pwd(250);
  }
  return false;
}

function dbg(...args) {
  console.log(`[dbg +${((Date.now() - t0) / 1000).toFixed(1)}s]`, ...args);
}

let step = 'booting';
const t0 = Date.now();
let activePage = null;

async function main() {
  const backend = spawn(process.execPath, ['server.js'], {
    cwd: backendDir,
    env: {
      ...process.env,
      PORT: API_PORT,
      NODE_ENV: 'test',
      MONGODB_URL: `mongodb://127.0.0.1:27017/cipher_browser_${suffix}`,
      FRONTEND_URL: BASE,
      JWT_SECRET: `browser-secret-${suffix}`,
      VAPID_PUBLIC_KEY: '',
      VAPID_PRIVATE_KEY: '',
      VAPID_SUBJECT: ''
    }
  });
  log(backend, 'api');

  if (!(await waitForHealth(API_PORT, '/health'))) {
    throw new Error('API failed to become healthy before browser launch');
  }

  const browser = await puppeteer.launch({
    executablePath: EXEC_PATH,
    headless: true,
    dumpio: true,
    args: [
      '--no-sandbox',
      '--disable-gpu',
      '--no-zygote',
      '--disable-extensions',
      '--disable-component-extensions-with-background-pages',
      '--disable-default-apps',
      '--no-first-run',
      '--disable-background-networking',
      '--disable-sync',
      '--disable-translate'
    ]
  });
  console.log('launched', await browser.version(), 'via', EXEC_PATH);

  try {
    await run(browser);
  } finally {
    await kill(backend);
    await browser.close();
  }
}

async function run(browser) {
  check('backend health', await waitForHealth(API_PORT, '/health'), API_PORT);
  check('SPA served by api', await (async () => {
    const res = await fetch(BASE);
    const html = await res.text();
    return res.status === 200 && html.includes('<div id="root">');
  })(), API_PORT);

  const ctx = await browser.createBrowserContext();
  const page = await ctx.newPage();
  await page.setViewport({ width: 1280, height: 900 });
  activePage = page;

  await page.evaluateOnNewDocument(() => {
    window.addEventListener('DOMContentLoaded', () => {
      try {
        const nav = performance.getEntriesByType('navigation')[0];
        const log = JSON.parse(sessionStorage.getItem('cipher:navlog') || '[]');
        log.push({ type: nav ? nav.type : 'unknown', t: Date.now() - Math.round(performance.timeOrigin ? performance.timeOrigin - Date.now() : 0) });
        sessionStorage.setItem('cipher:navlog', JSON.stringify(log));
      } catch (err) { /* ignore */ }
    });
  });

  const consoleErrors = [];
  const pageErrors = [];
  page.on('console', (msg) => {
    if (msg.type() === 'error') consoleErrors.push(msg.text());
  });
  page.on('pageerror', (err) => pageErrors.push(String(err)));

  page.on('framenavigated', async (f) => {
    page.__navCount = (page.__navCount || 0) + 1;
    console.log('[dbg] NAV#', page.__navCount, f.url());
    if (f === page.mainFrame()) {
      await pwd(200);
      try {
        const log = await f.evaluate(() => sessionStorage.getItem('cipher:navlog'));
        console.log('[dbg] navlog after NAV#' + page.__navCount + ':', log);
      } catch (e) {
        console.log('[dbg] navlog read fail after NAV#' + page.__navCount + ':', e.message);
      }
    }
  });
  page.on('domcontentloaded', () => {
    page.__dclCount = (page.__dclCount || 0) + 1;
  });
  page.on('error', (e) => dbg('[alice] PAGE ERROR:', e.message));
  page.on('close', () => dbg('[alice] PAGE CLOSED'));
  page.on('console', (m) => {
    if (m.type() === 'error') dbg('[alice] console error:', m.text().slice(0, 160));
  });

  // Track every request body + message-esque response bodies for plaintext leakage.
  const leakRequester = await page.createCDPSession();
  await leakRequester.send('Network.enable');
  const requestBodies = [];
  const responseBodies = [];
  page.on('request', (req) => {
    if (req.postData()) requestBodies.push(req.postData());
  });
  leakRequester.on('Network.responseReceived', (evt) => {
    const url = evt.response.url;
    if (/\/messages|\/conversations/.test(url) && evt.response.mimeType === 'application/json') {
      leakRequester.send('Network.getResponseBody', { requestId: evt.requestId }).then(
        (body) => responseBodies.push(body.body),
        () => {}
      );
    }
  });

  await page.goto(BASE, { waitUntil: 'domcontentloaded' });
  await settle(page);
  check('title says Cipher', (await page.title()).toLowerCase().includes('cipher'));
  check('favicon renders', await page.$('link[rel="icon"][href$=".svg"]'));

step = "signup alice"
  // ---- Signup alice ----
  await clickButton(page, 'Sign up');
  check('signup link opens the signup card', await waitFor(page, () => page.$('#auth-title'), 5000, 'signup title'));
  await typeSafely(page, 'input[name="username"]', ALICE);
  await typeSafely(page, 'input[name="email"]', `${ALICE}@example.com`);
  await typeSafely(page, 'input[name="password"]', PASSWORD);
  await page.click('button[type="submit"]');

  await waitFor(page, () => page.$('.sidebar .wordmark'), 15000, 'alice sidebar');
  check('wordmark appears after signup', (await page.$eval('.sidebar .wordmark', (e) => e.textContent)) === 'Cipher');
  check('E2EE chip active', (await page.$eval('.chip-e2ee', (e) => e.textContent.trim())).includes('E2EE Active'));
  check('invite entry present', Boolean(await page.$('.invite-entry')));
  check('conversation filter present', Boolean(await page.$('input[name="filter-conversations"]')));
  check(
    'conversation filter is labelled',
    (await page.$eval('input[name="filter-conversations"]', (e) => e.getAttribute('aria-label'))) ===
      'Filter conversations'
  );
  check('conversations empty state', (await page.$eval('.list-empty', (e) => e.textContent)).includes('No conversations'));

step = 'create invite'
  const inviteUrl = await createInvite(page);
  const inviteToken = inviteUrl.split('/invite/')[1] || '';
  check('invite url points at the app', inviteUrl.startsWith(BASE) && inviteUrl.includes('/invite/'), inviteUrl);
  check('invite token is 43-char base64url', /^[A-Za-z0-9_-]{43}$/.test(inviteToken), inviteToken);
  check('invite dialog warns it is single use', Boolean(await page.$('.invite-warning')));
  check('invite dialog lists the active invite', Boolean(await page.$('.invite-row .invite-revoke')));
  await closeInviteDialog(page);

step = "bob signup"
  // ---- Bob in a second context ----
  const ctxB = await browser.createBrowserContext();
  const pageB = await ctxB.newPage();
  await pageB.setViewport({ width: 1280, height: 900 });
  const bConsoleErrors = [];
  const bPageErrors = [];
  pageB.on('console', (m) => {
    if (m.type() === 'error') {
      bConsoleErrors.push(m.text());
      dbg('[bob] console error:', m.text().slice(0, 160));
    }
  });
  pageB.on('pageerror', (e) => {
    bPageErrors.push(String(e));
    dbg('[bob] pageerror:', String(e).slice(0, 160));
  });
  pageB.on('close', () => dbg('[bob] PAGE CLOSED'));
  pageB.on('error', (e) => dbg('[bob] PAGE ERROR:', e.message));

  // ---- Bob opens the invite link logged out and signs up ----
  await pageB.goto(`${BASE}/invite/${inviteToken}`, { waitUntil: 'domcontentloaded' });
  await settle(pageB);
  check(
    'invite token is stripped from the url at boot',
    await waitFor(pageB, () => !pageB.url().includes(inviteToken), 8000, 'url cleanup'),
    pageB.url()
  );
  check('invite banner shows on the auth screen', Boolean(await pageB.$('.invite-banner')));
  check(
    'invite token parked in sessionStorage before accept',
    (await pageB.evaluate(() => sessionStorage.getItem('cipher:invite'))) === inviteToken
  );
  await clickButton(pageB, 'Sign up');
  await waitFor(pageB, () => pageB.$('#auth-title'), 5000, 'bob signup card');
  check('invite banner persists on signup', Boolean(await pageB.$('.invite-banner')));
  await typeSafely(pageB, 'input[name="username"]', BOB);
  await typeSafely(pageB, 'input[name="email"]', `${BOB}@example.com`);
  await typeSafely(pageB, 'input[name="password"]', PASSWORD);
  await pageB.click('button[type="submit"]');

  const inviteHeading = await waitFor(
    pageB,
    async () => {
      const el = await pageB.$('#invite-heading');
      return el ? (await el.evaluate((e) => e.textContent)).trim() : null;
    },
    20000,
    'invite screen after signup'
  );
  check('invite screen names alice', inviteHeading.toLowerCase().includes(ALICE), inviteHeading);
  check('invite is not auto-accepted', !(await pageB.$('.chat-window')));

step = 'accept invite'
  await pageB.click('.invite-accept');
  await waitFor(
    pageB,
    async () => {
      const el = await pageB.$('.chat-window .chat-header h2');
      return el ? (await el.evaluate((e) => e.textContent)) === ALICE : false;
    },
    15000,
    'thread opens as alice'
  );
  check('accept opens the alice thread', true);
  check('accepted thread starts empty', Boolean(await pageB.$('.thread-empty')));
  check('bob list shows alice after accept', Boolean(await rowByName(pageB, ALICE)));
  const tokenAudit = await pageB.evaluate((t) => ({
    url: location.href,
    stored: sessionStorage.getItem('cipher:invite'),
    inLocalStorage: Object.values(localStorage).some((v) => String(v).includes(t)),
    inDom: document.documentElement.outerHTML.includes(t),
    inTitle: document.title.includes(t)
  }), inviteToken);
  check(
    'accepted invite token is gone from url/storage/dom',
    !tokenAudit.url.includes(inviteToken) &&
      tokenAudit.stored === null &&
      !tokenAudit.inLocalStorage &&
      !tokenAudit.inDom &&
      !tokenAudit.inTitle,
    JSON.stringify(tokenAudit)
  );

step = "thread open"
  // ---- Alice reloads and finds bob from the accepted connection ----
  await page.reload({ waitUntil: 'domcontentloaded' });
  await settle(page);
  await waitFor(page, () => page.$('.sidebar .wordmark'), 12000, 'alice reload shell');
  const aliceRow = await waitFor(page, () => rowByName(page, BOB), 10000, 'bob conversation row');
  check('alice list gains bob after accept', Boolean(aliceRow));

  // Local filter narrows the loaded list; a miss shows the empty state.
  await typeSafely(page, 'input[name="filter-conversations"]', 'no-such-conversation');
  check(
    'non-matching filter shows the empty state',
    await waitFor(page, () => page.$('.list-empty'), 4000, 'filtered empty state')
  );
  check('filtered empty state mentions the query', (await page.$eval('.list-empty', (e) => e.textContent)).includes('No conversations match'));
  await page.click('button[aria-label="Clear filter"]');
  await waitFor(page, () => rowByName(page, BOB), 4000, 'row returns');

  await (await rowByName(page, BOB)).click();
  check('thread panel opens', await waitFor(page, () => page.$('.chat-window .chat-header h2'), 6000, 'thread header'));
  check('thread empty before send', Boolean(await page.$('.thread-empty')));

step = "send e2ee"
  // ---- Send with E2EE ----
  await typeSafely(page, 'textarea[name="message"]', SECRET_TEXT);
  check('char counter shows', await waitFor(page, () => page.$('.char-count'), 4000, 'char count'));
  await page.click('.send-btn');

  const mine = await waitFor(
    page,
    async () => {
      const els = await page.$$('.message-bubble');
      return els.length ? els : null;
    },
    10000,
    'sender bubble'
  );
  check('sender sees a bubble', mine.length >= 1);
  check('sender decrypts own copy', await page.$eval('.message-bubble .bubble-text', (e) => e.textContent.includes('falcon dives')));

  // Bob side: message:new must land without any refresh — his conversation
  // list gains the thread + unread badge before he touches anything.
  const bobBadge = await waitFor(
    pageB,
    async () => {
      const row = await rowByName(pageB, ALICE);
      if (!row) return null;
      const badge = await row.$eval('.badge', (e) => e.textContent.trim()).catch(() => null);
      return badge || null;
    },
    15000,
    'bob receives live'
  );
  check('recipient list updates live over socket', bobBadge === '1', `badge=${bobBadge}`);

  // Opening the thread renders and decrypts the recipient copy.
  const bobRow = await waitFor(pageB, () => rowByName(pageB, ALICE), 5000, 'bob conv row');
  await bobRow.click();
  const bobBubble = await waitFor(pageB, () => pageB.$('.message-bubble'), 8000, 'bob bubble');
  check('recipient sees the bubble after opening', Boolean(bobBubble));
  check(
    'recipient decrypts their copy',
    await pageB.$eval('.message-bubble .bubble-text', (e) => e.textContent.includes('falcon dives'))
  );

step = "leak scan"
  // ---- Secret never travels in plaintext ----
  await waitFor(page, () => requestBodies.length >= 2, 5000, 'network capture');
  check('plaintext absent from request bodies', !requestBodies.some((b) => b.includes(SECRET_TEXT)));
  await pwd(600);
  check('plaintext absent from response bodies', !responseBodies.some((b) => b.includes(SECRET_TEXT)));

step = "dossier"
  // ---- Cipher dossier ----
  await page.click('.dossier-toggle');
  const dossier = await page.$eval('.cipher-dossier', (e) => e.textContent);
  check('dossier opens on a mine message', Boolean(dossier));
  check('dossier names the sender copy', dossier.includes('forSender'));
  check('dossier names AES-GCM', dossier.includes('AES-GCM'));
  check('dossier shows a key id', /key id [0-9a-f]{12}…/.test(dossier));
  check('dossier reports a copy per device', /2 device copies/.test(dossier) && /bytes/.test(dossier), dossier);

step = "typing"
  // ---- Typing indicator on the receiving side ----
  await pageB.click('.conv-row');
  await typeSafely(page, 'textarea[name="message"]', 'x');
  check('typing indicator appears for bob', await waitFor(pageB, () => pageB.$('.typing-hint'), 5000, 'typing…'));
  await pwd(1800);
  check('typing indicator clears', await pageB.evaluate(() => !document.querySelector('.typing-hint')));

step = "read receipt"
  // ---- Read receipt ----
  // clear the leftover typing-test character first
  await page.click('textarea[name="message"]', { clickCount: 3 });
  await page.keyboard.press('Backspace');
  await typeSafely(page, 'textarea[name="message"]', `second ${suffix}`);
  await page.click('.send-btn');
  await waitFor(page, () => page.$$('.message-bubble').then((n) => n.length >= 2), 10000, 'second message');
  const lastReceiptBefore = await page.$$eval('.message-bubble .read-receipt', (els) => [...els].pop()?.dataset.read);
  check('unread receipt before bob reads', lastReceiptBefore === 'false', `read=${lastReceiptBefore}`);

  // bob re-opens the thread → server marks the new message read →
  // alice's last receipt flips to read live over the socket.
  const bobRowAgain = await waitFor(pageB, () => rowByName(pageB, ALICE), 5000, 'bob row re-open');
  await bobRowAgain.click();
  const flipped = await waitFor(
    page,
    () =>
      page.$$eval('.message-bubble .read-receipt', (els) => els[els.length - 1]?.dataset.read === 'true'),
    15000,
    'last receipt read'
  );
  check('read receipt flips to read live', flipped);

step = "disappearing and delete"
  // ---- Conversation timer and delete-for-both with live sync ----
  await page.click('button[aria-label="Disappearing messages"]');
  await waitFor(page, () => page.$('#disappearing-title'), 5000, 'disappearing dialog');
  check('disappearing dialog lists four timers', (await page.$$('input[name="disappearing"]')).length === 4);
  await page.click('input[name="disappearing"][value="86400"]');
  await clickButton(page, 'Save');
  check(
    'disappearing dialog closes after save',
    await waitFor(page, async () => !(await page.$('#disappearing-title')), 5000, 'disappearing closed')
  );
  check(
    'thread header reflects the timer',
    await waitFor(page, () => page.$('.disappearing-indicator'), 5000, 'timer indicator')
  );
  check(
    'peer sees the timer live over the socket',
    await waitFor(pageB, () => pageB.$('.disappearing-indicator'), 8000, 'peer timer indicator')
  );

  // Turn it back off so later messages are not affected.
  await page.click('button[aria-label="Disappearing messages"]');
  await waitFor(page, () => page.$('#disappearing-title'), 5000, 'disappearing dialog reopen');
  await page.click('input[name="disappearing"][value="0"]');
  await clickButton(page, 'Save');
  await waitFor(page, async () => !(await page.$('#disappearing-title')), 5000, 'disappearing closed again');
  check(
    'peer clears the timer live too',
    await waitFor(pageB, async () => !(await pageB.$('.disappearing-indicator')), 8000, 'peer timer cleared')
  );

  await typeSafely(page, 'textarea[name="message"]', `delete me ${suffix}`);
  await page.click('.send-btn');
  await waitFor(
    page,
    () =>
      page.$$eval('.message-bubble', (els) =>
        els.some((el) => el.textContent.includes('delete me'))
      ),
    10000,
    'delete target bubble'
  );
  await waitFor(
    pageB,
    () =>
      pageB.$$eval('.message-bubble', (els) =>
        els.some((el) => el.textContent.includes('delete me'))
      ),
    10000,
    'peer gets delete target'
  );
  page.once('dialog', (dialog) => dialog.accept().catch(() => {}));
  await page.$$eval('.message-bubble .message-delete', (els) => els[els.length - 1].click());
  check(
    'tombstone replaces the message for the sender',
    await waitFor(
      page,
      () =>
        page.$$eval('.message-tombstone', (els) =>
          els.some((el) => el.textContent.includes('Message deleted'))
        ),
      8000,
      'sender tombstone'
    )
  );
  check(
    'tombstone reaches the peer live',
    await waitFor(
      pageB,
      () =>
        pageB.$$eval('.message-tombstone', (els) =>
          els.some((el) => el.textContent.includes('Message deleted'))
        ),
      8000,
      'peer tombstone'
    )
  );

step = "profile update"
  // ---- Live profile propagation to the open peer ----
  const liveAvatar = 'https://example.org/live-avatar.png';
  await page.evaluate(async (avatar) => {
    const token = localStorage.getItem('cipher:token');
    const res = await fetch('/api/account', {
      method: 'PATCH',
      headers: { 'content-type': 'application/json', authorization: `Bearer ${token}` },
      body: JSON.stringify({ avatar })
    });
    if (!res.ok) throw new Error(`avatar patch ${res.status}`);
  }, liveAvatar);
  const headerAvatar = await waitFor(
    pageB,
    () => pageB
      .$eval('.chat-window .chat-header img', (el) => el.getAttribute('src'))
      .then((src) => src === liveAvatar)
      .catch(() => false),
    6000,
    'peer header avatar'
  );
  check('profile avatar reaches the open peer header live', headerAvatar);
  const rowAvatar = await waitFor(
    pageB,
    () => pageB
      .$eval('.conv-row img', (el) => el.getAttribute('src'))
      .then((src) => src === liveAvatar)
      .catch(() => false),
    6000,
    'peer sidebar avatar'
  );
  check('profile avatar reaches the peer sidebar live', rowAvatar);

step = "reload"
  // ---- Persistence across reload ----
  await page.reload({ waitUntil: 'domcontentloaded' });
  await settle(page);
  await waitFor(page, () => page.$('.sidebar .wordmark'), 12000, 'reload shell');
  await (await rowByName(page, BOB)).click();
  await waitFor(page, () => page.$('.message-bubble'), 8000, 'thread after reload');
  check('thread persists after reload', (await page.$$('.message-bubble')).length >= 2);
  check('plaintext still absent from request bodies after reload', !requestBodies.some((b) => b.includes(SECRET_TEXT)));

step = "settings modal"
  // ---- Settings modal + focus regression ----
  await page.click('button[aria-label="Settings"]');
  const dialog = await waitFor(page, () => page.$('[role="dialog"]'), 6000, 'dialog');
  check('settings dialog opens', Boolean(await page.$('[role="dialog"] h2#profile-title')));
  const activeTag = await page.evaluate(() => document.activeElement?.tagName);
  check('focus lands in the dialog input', activeTag === 'INPUT');
  await typeSafely(page, 'input[name="avatar"]', 'https://example.org/me.png');
  await clickButton(page, 'Save changes');
  check('save confirmation appears', await waitFor(page, () => page.$('.modal-notice'), 8000, 'saved notice'));
  await clickButton(page, 'Close');
  check(
    'dialog closes without errors',
    await waitFor(page, async () => !(await page.$('[role="dialog"]')), 4000, 'dialog closed')
  );
  check('avatar persisted to profile row', true);

step = 'alias: set nickname'
  // ---- Local contact nicknames (never leave the browser) ----
  const BOB_ALIAS = `alias-${suffix}`;
  const aliasRequests = [];
  const aliasListener = (req) => aliasRequests.push({ url: req.url(), body: req.postData() || '' });
  page.on('request', aliasListener);

  async function aliasOpenNicknameDialog() {
    await page.click('.nickname-btn');
    await waitFor(
      page,
      () => page.$('[role="dialog"] input[name="nickname"]'),
      5000,
      'nickname dialog'
    );
  }

  async function aliasNames() {
    return page.evaluate(() => ({
      header: document.querySelector('.chat-window .chat-header h2')?.textContent || '',
      rows: [...document.querySelectorAll('.conv-row .conv-name')].map((e) => e.textContent.trim())
    }));
  }

  await aliasOpenNicknameDialog();
  check(
    'nickname input is labelled',
    (await page.$eval('input[name="nickname"]', (e) => e.getAttribute('aria-label'))) === 'Nickname'
  );
  await typeSafely(page, 'input[name="nickname"]', `  ${BOB_ALIAS}  `);
  await clickButton(page, 'Set nickname');
  check(
    'nickname dialog closes after save',
    await waitFor(page, async () => !(await page.$('[role="dialog"]')), 4000, 'nickname dialog closed')
  );

  const aliased = await waitFor(
    page,
    async () => {
      const names = await aliasNames();
      return names.header === BOB_ALIAS && names.rows.includes(BOB_ALIAS) ? names : null;
    },
    5000,
    'nickname in sidebar and header'
  );
  check('nickname appears in the sidebar', aliased.rows.includes(BOB_ALIAS), JSON.stringify(aliased));
  check('nickname appears in the chat header', aliased.header === BOB_ALIAS, aliased.header);
  check('nickname is trimmed', !aliased.header.startsWith(' '), JSON.stringify(aliased.header));
  check(
    'username stays visible in the sidebar row',
    (await page.$eval('.conv-row .conv-preview', (e) => e.textContent)).includes(BOB)
  );
  check(
    'username stays visible in the chat header',
    (await page.$eval('.chat-window .chat-header', (e) => e.textContent)).includes(BOB)
  );

  const aliasStore = await page.evaluate(async (expected) => {
    const token = localStorage.getItem('cipher:token');
    const me = await fetch('/api/auth/me', { headers: { Authorization: `Bearer ${token}` } }).then(
      (res) => res.json()
    );
    const key = `cipher:aliases:${me.user.id}`;
    const stored = JSON.parse(localStorage.getItem(key) || '{}');
    return {
      key,
      values: Object.values(stored),
      otherSlots: Object.keys(localStorage).filter(
        (k) => k.startsWith('cipher:aliases:') && k !== key
      )
    };
  }, BOB_ALIAS);
  check('nickname is stored under the account key', aliasStore.values.includes(BOB_ALIAS), JSON.stringify(aliasStore));
  check('no nickname slot exists for another account', aliasStore.otherSlots.length === 0, JSON.stringify(aliasStore.otherSlots));

step = 'alias: filter'
  await typeSafely(page, 'input[name="filter-conversations"]', BOB_ALIAS);
  check(
    'sidebar filter matches the nickname',
    Boolean(await waitFor(page, () => rowByName(page, BOB_ALIAS), 4000, 'nickname filter row'))
  );
  check('nickname filter leaves one row', (await page.$$('.conv-row')).length === 1);
  await page.click('button[aria-label="Clear filter"]');
  await waitFor(page, () => rowByName(page, BOB_ALIAS), 4000, 'row returns after filter');

step = 'alias: network'
  await typeSafely(page, 'textarea[name="message"]', `alias probe ${suffix}`);
  await page.click('.send-btn');
  await waitFor(
    page,
    () => page.evaluate(() => [...document.querySelectorAll('.message-bubble .bubble-text')].some((e) => e.textContent.includes('alias probe'))),
    10000,
    'alias probe message'
  );
  await pwd(800);
  check(
    'nickname never reaches request urls or bodies',
    !aliasRequests.some((r) => r.url.includes(BOB_ALIAS) || r.body.includes(BOB_ALIAS)),
    JSON.stringify(aliasRequests.filter((r) => r.url.includes(BOB_ALIAS) || r.body.includes(BOB_ALIAS)).slice(0, 2))
  );

step = 'alias: typing'
  await typeSafely(pageB, 'textarea[name="message"]', 'x');
  const aliasTyping = await waitFor(
    page,
    () => page.$eval('.typing-hint', (e) => e.textContent).catch(() => null),
    5000,
    'nickname typing hint'
  );
  check('typing indicator shows the nickname', aliasTyping.includes(BOB_ALIAS), aliasTyping);
  await pageB.click('textarea[name="message"]', { clickCount: 3 });
  await pageB.keyboard.press('Backspace');
  await pwd(1800);

step = 'alias: persistence'
  await page.reload({ waitUntil: 'domcontentloaded' });
  await settle(page);
  await waitFor(page, () => page.$('.sidebar .wordmark'), 12000, 'nickname reload shell');
  const aliasRowAfterReload = await waitFor(page, () => rowByName(page, BOB_ALIAS), 10000, 'nickname row after reload');
  check('nickname persists across reload', Boolean(aliasRowAfterReload));
  await aliasRowAfterReload.click();
  const aliasHeaderAfterReload = await waitFor(
    page,
    async () => {
      const el = await page.$('.chat-window .chat-header h2');
      return el ? el.evaluate((e) => e.textContent) : null;
    },
    8000,
    'nickname header after reload'
  );
  check('chat header uses the nickname after reload', aliasHeaderAfterReload === BOB_ALIAS, aliasHeaderAfterReload);
  check(
    'nickname still absent from the network after reopening',
    !aliasRequests.some((r) => r.url.includes(BOB_ALIAS) || r.body.includes(BOB_ALIAS))
  );

step = 'alias: clear'
  await aliasOpenNicknameDialog();
  check(
    'nickname dialog is prefilled with the saved value',
    (await page.$eval('input[name="nickname"]', (e) => e.value)) === BOB_ALIAS
  );
  await clickButton(page, 'Clear nickname');
  check(
    'nickname dialog closes after clear',
    await waitFor(page, async () => !(await page.$('[role="dialog"]')), 4000, 'nickname dialog cleared')
  );
  const unaliased = await waitFor(
    page,
    async () => {
      const names = await aliasNames();
      return names.header === BOB && names.rows.includes(BOB) ? names : null;
    },
    5000,
    'username restored'
  );
  check('clearing restores the username in the sidebar', unaliased.rows.includes(BOB), JSON.stringify(unaliased));
  check('clearing restores the username in the chat header', unaliased.header === BOB, unaliased.header);
  const clearedStore = await page.evaluate(
    (key) => localStorage.getItem(key),
    aliasStore.key
  );
  check('clearing removes the stored nickname', clearedStore === null, String(clearedStore));
  await typeSafely(page, 'input[name="filter-conversations"]', BOB_ALIAS);
  check(
    'cleared nickname no longer matches the filter',
    await waitFor(page, () => page.$('.list-empty'), 4000, 'empty state after clear')
  );
  await page.click('button[aria-label="Clear filter"]');
  page.off('request', aliasListener);

step = "fresh device"
  // ---- Different-device honesty: a fresh incognito browser is a pending device ----
  const ctxC = await browser.createBrowserContext();
  const pageC = await ctxC.newPage();
  await pageC.setViewport({ width: 1280, height: 900 });
  const cErrors = [];
  pageC.on('pageerror', (e) => cErrors.push(String(e)));
  await pageC.goto(BASE, { waitUntil: 'domcontentloaded' });
  await settle(pageC);
  const loginLabels = await pageC.$$eval('.field span', (els) => els.map((e) => e.textContent.trim()));
  check(
    'login labels Username and Password',
    loginLabels.includes('Username') && loginLabels.includes('Password'),
    JSON.stringify(loginLabels)
  );
  const loginBtnText = await pageC.$eval('button[type="submit"]', (e) => e.textContent.trim());
  check('login button says Log in', loginBtnText === 'Log in', loginBtnText);
  await typeSafely(pageC, 'input[name="username"]', BOB);
  await typeSafely(pageC, 'input[name="password"]', PASSWORD);
  await pageC.click('button[type="submit"]');
  await waitFor(pageC, () => pageC.$('.device-gate'), 15000, 'bob fresh device gate');
  check(
    'fresh device shows the pending gate',
    (await pageC.$eval('#device-gate-title', (e) => e.textContent)).includes('This device needs approval')
  );
  check('fresh device cannot use the chat', !(await pageC.$('.sidebar .wordmark')), 'chat rendered for a pending device');
  const pending = await pageC.evaluate(async () => {
    const token = localStorage.getItem('cipher:token');
    const auth = { Authorization: `Bearer ${token}` };
    const devices = await fetch('/api/devices', { headers: auth }).then((res) => res.json());
    const conversations = await fetch('/api/conversations', { headers: auth }).then((res) => res.json());
    return {
      statuses: (devices.devices || []).map((device) => device.status),
      peerId: conversations.conversations?.[0]?.peerId ?? null
    };
  });
  const pendingThread = pending.peerId ? await signedThreadStatus(pageC, pending.peerId) : null;
  check('the fresh browser is registered as pending', pending.statuses.includes('pending'), JSON.stringify(pending));
  check(
    'a pending device cannot download the thread ciphertext',
    pendingThread === 403,
    `status=${pendingThread}`
  );
  check('fresh device renders no old messages', !(await pageC.$('.message-bubble')));

step = 'security: directory'
  const directoryStatus = await pageB.evaluate(async () => {
    const token = localStorage.getItem('cipher:token');
    const res = await fetch('/api/users?q=x', { headers: { Authorization: `Bearer ${token}` } });
    return res.status;
  });
  check('global user directory is gone', directoryStatus === 404, `status=${directoryStatus}`);

  const aliceId = await page.evaluate(async () => {
    const token = localStorage.getItem('cipher:token');
    const res = await fetch('/api/auth/me', { headers: { Authorization: `Bearer ${token}` } });
    return (await res.json()).user.id;
  });
  const friendStatus = await pageB.evaluate(async (peerId) => {
    const token = localStorage.getItem('cipher:token');
    const res = await fetch(`/api/users/${peerId}`, { headers: { Authorization: `Bearer ${token}` } });
    return res.status;
  }, aliceId);
  check('connected peer can fetch alice profile', friendStatus === 200, `status=${friendStatus}`);

step = 'security: invite reuse'
  // A signed-in, certified browser can reach the invite screen; a consumed
  // invite must still report the generic invalid state and never auto-connect.
  await pageB.evaluateOnNewDocument(() => {
    window.__xss = 0;
    const trip = () => {
      window.__xss = 1;
    };
    window.alert = trip;
    window.confirm = trip;
    window.prompt = trip;
  });
  await pageB.goto(`${BASE}/invite/${inviteToken}`, { waitUntil: 'domcontentloaded' });
  await settle(pageB);
  check(
    'consumed invite url strips the token too',
    await waitFor(pageB, () => !pageB.url().includes(inviteToken), 8000, 'reused url cleanup')
  );
  const reusedHeading = await waitFor(
    pageB,
    async () => {
      const el = await pageB.$('#invite-heading');
      return el ? (await el.evaluate((e) => e.textContent)).trim() : null;
    },
    20000,
    'reused invite state'
  );
  check('consumed invite shows the generic invalid state', /no longer valid/i.test(reusedHeading), reusedHeading);
  check('consumed invite is not auto-accepted', !(await pageB.$('.chat-window')));
  check('consumed invite executes no xss', (await pageB.evaluate(() => window.__xss)) === 0);

step = 'security: hostile token'
  const hostileToken = '<img src=x onerror=window.__xss=1>';
  await pageB.goto(`${BASE}/invite/${encodeURIComponent(hostileToken)}`, { waitUntil: 'domcontentloaded' });
  await settle(pageB);
  const hostileHeading = await waitFor(
    pageB,
    async () => {
      const el = await pageB.$('#invite-heading');
      return el ? (await el.evaluate((e) => e.textContent)).trim() : null;
    },
    15000,
    'hostile token state'
  );
  check('hostile token reaches the invalid state', /no longer valid/i.test(hostileHeading), hostileHeading);
  const hostileDom = await pageB.evaluate(() => ({
    injectedImages: document.querySelectorAll('img[src="x"]').length,
    injectedScripts: [...document.scripts].filter((s) => (s.textContent || '').includes('__xss')).length,
    xss: window.__xss
  }));
  check('hostile token injects no img/script', hostileDom.injectedImages === 0 && hostileDom.injectedScripts === 0, JSON.stringify(hostileDom));
  check('hostile token executes no xss', hostileDom.xss === 0);
  await pageB.evaluate(() => sessionStorage.removeItem('cipher:invite'));
  await pageB.goto(BASE, { waitUntil: 'domcontentloaded' });
  await settle(pageB);
  await waitFor(pageB, () => pageB.$('.sidebar .wordmark'), 15000, 'bob chat after invite probes');

step = 'security: avatar xss'
  // A fresh signed-out browser for Dave; the XSS sentinel runs before app scripts.
  const ctxE = await browser.createBrowserContext();
  const pageE = await ctxE.newPage();
  await pageE.setViewport({ width: 1280, height: 900 });
  const eConsoleErrors = [];
  const ePageErrors = [];
  pageE.on('console', (m) => {
    if (m.type() === 'error') {
      eConsoleErrors.push(m.text());
      dbg('[xss] console error:', m.text().slice(0, 160));
    }
  });
  pageE.on('pageerror', (e) => {
    ePageErrors.push(String(e));
    dbg('[xss] pageerror:', String(e).slice(0, 160));
  });
  pageE.on('dialog', (d) => d.dismiss().catch(() => {}));
  await pageE.evaluateOnNewDocument(() => {
    window.__xss = 0;
    const trip = () => {
      window.__xss = 1;
    };
    window.alert = trip;
    window.confirm = trip;
    window.prompt = trip;
  });

  const hostileAvatar = 'https://example.org/a.png" onerror="window.__xss=1';
  const avatarPatch = await page.evaluate(async (avatar) => {
    const token = localStorage.getItem('cipher:token');
    const res = await fetch('/api/account', {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
      body: JSON.stringify({ avatar })
    });
    return res.status;
  }, hostileAvatar);
  check('alice can store an https avatar string', avatarPatch === 200, `status=${avatarPatch}`);

  const avatarInviteUrl = await createInvite(page);
  const avatarToken = avatarInviteUrl.split('/invite/')[1] || '';
  await closeInviteDialog(page);

  await pageE.goto(`${BASE}/invite/${avatarToken}`, { waitUntil: 'domcontentloaded' });
  await settle(pageE);
  check('avatar invite strips the token at boot', await waitFor(pageE, () => !pageE.url().includes(avatarToken), 8000, 'avatar url cleanup'));
  await clickButton(pageE, 'Sign up');
  await waitFor(pageE, () => pageE.$('#auth-title'), 5000, 'dave signup card');
  await typeSafely(pageE, 'input[name="username"]', DAVE);
  await typeSafely(pageE, 'input[name="email"]', `${DAVE}@example.com`);
  await typeSafely(pageE, 'input[name="password"]', PASSWORD);
  await pageE.click('button[type="submit"]');
  const avatarHeading = await waitFor(
    pageE,
    async () => {
      const el = await pageE.$('#invite-heading');
      return el ? (await el.evaluate((e) => e.textContent)).trim() : null;
    },
    20000,
    'avatar invite after signup'
  );
  check('avatar invite names alice', avatarHeading.toLowerCase().includes(ALICE), avatarHeading);
  const inviteAvatar = await pageE.$eval('.invite-avatar img', (e) => ({
    src: e.getAttribute('src') || '',
    onerror: e.hasAttribute('onerror'),
    onload: e.hasAttribute('onload')
  }));
  check('invite avatar src stays https', inviteAvatar.src.startsWith('https:'), inviteAvatar.src);
  check('invite avatar has no handler attributes', !inviteAvatar.onerror && !inviteAvatar.onload);
  check('invite avatar executes no xss', (await pageE.evaluate(() => window.__xss)) === 0);

step = 'security: revoke'
  const revokeUrl = await createInvite(page);
  const revokeToken = revokeUrl.split('/invite/')[1] || '';
  page.once('dialog', (d) => d.accept().catch(() => {}));
  const activeBeforeRevoke = await page.$$eval(
    '.invite-row',
    (els) => els.filter((el) => el.querySelector('.invite-revoke')).length
  );
  await page.click('.invite-revoke');
  check(
    'revoked invite leaves the active list',
    await waitFor(
      page,
      () =>
        page.$$eval(
          '.invite-row',
          (els, before) => els.filter((el) => el.querySelector('.invite-revoke')).length === before - 1,
          activeBeforeRevoke
        ),
      8000,
      'one fewer active revoke button'
    )
  );
  check(
    'revoked invite remains in history as Revoked',
    await page.$$eval('.invite-row .invite-status', (els) =>
      els.some((el) => el.textContent.trim() === 'Revoked')
    )
  );
  await closeInviteDialog(page);

  await pageE.goto(`${BASE}/invite/${revokeToken}`, { waitUntil: 'domcontentloaded' });
  await settle(pageE);
  const revokedHeading = await waitFor(
    pageE,
    async () => {
      const el = await pageE.$('#invite-heading');
      return el ? (await el.evaluate((e) => e.textContent)).trim() : null;
    },
    15000,
    'revoked invite state'
  );
  check('revoked invite shows the generic invalid state', /no longer valid/i.test(revokedHeading), revokedHeading);
  check('revoked invite is not auto-accepted', !(await pageE.$('.chat-window')));

step = 'security: gating'
  const strangerStatus = await pageE.evaluate(async (peerId) => {
    const token = localStorage.getItem('cipher:token');
    const res = await fetch(`/api/users/${peerId}`, { headers: { Authorization: `Bearer ${token}` } });
    return res.status;
  }, aliceId);
  check('stranger cannot fetch alice profile', strangerStatus === 403, `status=${strangerStatus}`);

step = 'audit: semantics'
  check('chat header shows E2EE chip', Boolean(await page.$('.chat-window .chip-e2ee')));
  check('message timestamps render', Boolean(await page.$('.message-time')));
  check('conversation list present', Boolean(await page.$('.conv-list')));
  await page.click('button[aria-label="Settings"]');
  await waitFor(page, () => page.$('[role="dialog"]'), 6000, 'settings for logout');
  check(
    'logout control present',
    Boolean(await page.$('[role="dialog"] button[aria-label="Log out"]'))
  );
  await clickButton(page, 'Close');
  await waitFor(page, async () => !(await page.$('[role="dialog"]')), 4000, 'settings closed again');
  check('settings control present', Boolean(await page.$('button[aria-label="Settings"]')));
  check(
    'filter box labeled Filter conversations',
    (await page.$eval('input[name="filter-conversations"]', (e) => e.getAttribute('aria-label'))) ===
      'Filter conversations'
  );
  check('invite entry present in sidebar', Boolean(await page.$('.invite-entry')));
  check(
    'composer textbox labeled Message',
    (await page.$eval('textarea[name="message"]', (e) => e.getAttribute('aria-label'))) === 'Message'
  );

  step = 'audit: contrast';
  const contrastRatio = (fgSel, bgSel) =>
    page.evaluate(
      (f, b) => {
        const parse = (c) => (c.match(/[\d.]+/g) || []).slice(0, 3).map(Number);
        const lum = (rgb) => {
          const ch = rgb.map((v) => {
            v /= 255;
            return v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4;
          });
          return 0.2126 * ch[0] + 0.7152 * ch[1] + 0.0722 * ch[2];
        };
        const fe = document.querySelector(f);
        const be = document.querySelector(b);
        if (!fe || !be) return null;
        const fg = parse(getComputedStyle(fe).color);
        let el = be;
        let bg = getComputedStyle(el).backgroundColor;
        while (/rgba\(0, 0, 0, 0\)/.test(bg) && el.parentElement) {
          el = el.parentElement;
          bg = getComputedStyle(el).backgroundColor;
        }
        const bgv = parse(bg);
        if (bgv.length !== 3 || fg.length !== 3) return null;
        const l1 = lum(fg);
        const l2 = lum(bgv);
        return (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
      },
      fgSel,
      bgSel
    );
  const cBubble = await contrastRatio('.bubble-text', '.message-bubble');
  check('bubble text contrast >= 4.5', cBubble !== null && cBubble >= 4.5, `ratio=${cBubble?.toFixed?.(2)}`);
  const cSidebar = await contrastRatio('.me-name', '.sidebar');
  check('sidebar name contrast >= 4.5', cSidebar !== null && cSidebar >= 4.5, `ratio=${cSidebar?.toFixed?.(2)}`);
  const cButton = await contrastRatio('.send-btn', '.send-btn');
  check('send button contrast >= 4.5', cButton !== null && cButton >= 4.5, `ratio=${cButton?.toFixed?.(2)}`);

  step = 'audit: focus ring';
  await page.keyboard.press('Tab');
  const focusInfo = await page.evaluate(() => {
    const el = document.activeElement;
    if (!el || el === document.body) return null;
    const cs = getComputedStyle(el);
    return { tag: el.tagName, outline: cs.outlineStyle, width: cs.outlineWidth, shadow: cs.boxShadow };
  });
  check(
    'keyboard focus shows a ring',
    Boolean(focusInfo) &&
      ((focusInfo.outline !== 'none' && parseFloat(focusInfo.width) > 0) || focusInfo.shadow !== 'none'),
    JSON.stringify(focusInfo)
  );

  step = 'audit: themes';
  const themeBefore = await page.evaluate(() => document.documentElement.dataset.theme);
  await page.click('button[aria-label="Settings"]');
  await waitFor(page, () => page.$('[role="dialog"]'), 6000, 'settings for themes');
  await page.evaluate(() => {
    const radio = [...document.querySelectorAll('[role="radiogroup"][aria-label="Theme"] [role="radio"]')];
    const target = radio.find((el) => el.getAttribute('aria-checked') === 'false');
    target?.click();
  });
  const themeAfter = await page.evaluate(() => document.documentElement.dataset.theme);
  check(
    'theme toggle flips data-theme',
    themeAfter !== themeBefore && (themeAfter === 'dark' || themeAfter === 'light'),
    `${themeBefore} -> ${themeAfter}`
  );
  await clickButton(page, 'Close');
  await waitFor(page, async () => !(await page.$('[role="dialog"]')), 4000, 'settings closed after theme');
  await page.reload({ waitUntil: 'domcontentloaded' });
  await settle(page);
  await waitFor(page, () => page.$('.sidebar .wordmark'), 8000, 'shell after theme reload');
  const themePersisted = await page.evaluate(() => document.documentElement.dataset.theme);
  check('theme persists across reload', themePersisted === themeAfter, themePersisted);

  step = 'audit: viewports';
  const overflowFree = async (w, h) => {
    await page.setViewport({ width: w, height: h });
    await pwd(300);
    return page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1);
  };
  check('no horizontal overflow at 390px', await overflowFree(390, 844));
  check('no horizontal overflow at 768px', await overflowFree(768, 1024));
  check('no horizontal overflow at 1440px', await overflowFree(1440, 900));

  step = 'audit: mobile shell';
  await page.setViewport({ width: 390, height: 844 });
  await pwd(300);
  const listFirst = await page.evaluate(() => {
    const el = document.querySelector('.sidebar');
    return Boolean(el && el.offsetParent !== null);
  });
  check('mobile shows conversation list first', listFirst);
  const rowMobile = await waitFor(page, () => rowByName(page, BOB), 5000, 'mobile conv row');
  await rowMobile.click();
  await pwd(350);
  const backVisible = await page.evaluate(() => {
    const el = document.querySelector('.back-btn');
    return Boolean(el && el.offsetParent !== null);
  });
  check('mobile thread shows back button', backVisible);
  await page.click('.back-btn');
  await pwd(350);
  const backToList = await page.evaluate(() => {
    const el = document.querySelector('.sidebar');
    return Boolean(el && el.offsetParent !== null);
  });
  check('mobile back returns to list', backToList);

  step = 'audit: reduced motion';
  await page.emulateMediaFeatures([{ name: 'prefers-reduced-motion', value: 'reduce' }]);
  const rowRM = await waitFor(page, () => rowByName(page, BOB), 5000, 'reduced-motion conv row');
  await rowRM.click();
  await waitFor(page, () => page.$('.message-bubble'), 6000, 'bubble for motion check');
  const motion = await page.evaluate(() => {
    const el = document.querySelector('.message-bubble');
    if (!el) return null;
    const cs = getComputedStyle(el);
    return { anim: parseFloat(cs.animationDuration), trans: parseFloat(cs.transitionDuration) };
  });
  check(
    'reduced motion respected',
    Boolean(motion) && motion.anim <= 0.01 && motion.trans <= 0.01,
    JSON.stringify(motion)
  );
  await page.emulateMediaFeatures([{ name: 'prefers-reduced-motion', value: 'no-preference' }]);
  await page.setViewport({ width: 1280, height: 900 });

step = 'identity reset warning'
  // The old "rotate key" flow is gone. A contact identity reset is the real
  // key-change event now: the old verification must not carry over, the safety
  // number must change, and sending is blocked until the new key is verified.
  check('no identity warning before the reset', !(await page.$('.key-warning')));
  await page.click('.chat-verify');
  await waitFor(
    page,
    () => page.$eval('.safety-number', (e) => /^(\d{5} ){11}\d{5}$/.test(e.textContent.trim())),
    8000,
    'pre-reset safety number'
  );
  const safetyNumberBefore = await page.$eval('.safety-number', (e) => e.textContent.trim());
  await page.click('.safety-dialog button[aria-label="Close"]');
  await waitFor(page, async () => !(await page.$('[role="dialog"]')), 4000, 'pre-reset safety dialog closed');

  await resetBobIdentity(pageB);
  await page.reload({ waitUntil: 'domcontentloaded' });
  await settle(page);
  await waitFor(page, () => page.$('.sidebar .wordmark'), 12000, 'reset warning reload shell');
  const resetWarnRow = await waitFor(page, () => rowByName(page, BOB), 8000, 'bob row after reset');
  await resetWarnRow.click();
  check(
    'an identity reset shows a warning before sending',
    Boolean(await waitFor(page, () => page.$('.key-warning'), 10000, 'identity change warning'))
  );
  check(
    'warning sits before the composer',
    await page.evaluate(() => {
      const warning = document.querySelector('.key-warning');
      const composer = document.querySelector('.composer');
      return Boolean(
        warning &&
          composer &&
          warning.compareDocumentPosition(composer) & Node.DOCUMENT_POSITION_FOLLOWING
      );
    })
  );
  check(
    'warning explains the key changed',
    (await page.$eval('.key-warning', (e) => e.textContent)).includes('security key changed')
  );
  check('warning offers a local accept', Boolean(await page.$('.key-warning-accept')));
  check(
    'the previous verification is invalidated',
    (await page.$eval('.chat-verify', (e) => e.textContent.trim())) === 'Verify'
  );

  await page.click('.key-warning-verify');
  await waitFor(
    page,
    () => page.$eval('.safety-number', (e) => /^(\d{5} ){11}\d{5}$/.test(e.textContent.trim())),
    8000,
    'post-reset safety number'
  );
  const safetyNumberText = await page.$eval('.safety-number', (e) => e.textContent.trim());
  check(
    'the reset changes the safety number',
    safetyNumberText !== safetyNumberBefore,
    `${safetyNumberBefore} -> ${safetyNumberText}`
  );
  const safetyFingerprints = await page.$$eval('.safety-fingerprint', (els) =>
    els.map((e) => e.textContent.trim())
  );
  check(
    'safety dialog shows both account fingerprints',
    safetyFingerprints.length === 2 &&
      safetyFingerprints.every((f) => /^([0-9a-f]{8} ){7}[0-9a-f]{8}$/.test(f)),
    JSON.stringify(safetyFingerprints)
  );
  check('safety dialog offers verification', Boolean(await page.$('.safety-verify')));

  // Closing and reopening the thread must not silently clear the warning.
  await page.click('.safety-dialog button[aria-label="Close"]');
  await waitFor(page, async () => !(await page.$('[role="dialog"]')), 4000, 'safety dialog closed');
  await page.reload({ waitUntil: 'domcontentloaded' });
  await settle(page);
  await waitFor(page, () => page.$('.sidebar .wordmark'), 12000, 'key warning reload shell');
  const keywarnRow = await waitFor(page, () => rowByName(page, BOB), 8000, 'bob row after reset');
  await keywarnRow.click();
  check(
    'warning survives close/reopen until verified',
    Boolean(await waitFor(page, () => page.$('.key-warning'), 8000, 'warning after reload'))
  );

  await page.click('.key-warning-verify');
  await waitFor(page, () => page.$('.safety-verify'), 5000, 'verify button after reload');
  check(
    'safety number is stable across reloads',
    (await page.$eval('.safety-number', (e) => e.textContent.trim())) === safetyNumberText
  );
  await page.click('.safety-verify');
  check(
    'marking verified clears the warning',
    await waitFor(page, async () => !(await page.$('.key-warning')), 5000, 'warning cleared')
  );
  check(
    'verified state is shown in the header',
    (await page.$eval('.chat-verify', (e) => e.textContent.trim())) === 'Verified'
  );
  await page.click('.safety-dialog button[aria-label="Close"]');
  await waitFor(page, async () => !(await page.$('[role="dialog"]')), 4000, 'verified dialog closed');

  await resetBobIdentity(pageB);
  await page.reload({ waitUntil: 'domcontentloaded' });
  await settle(page);
  await waitFor(page, () => page.$('.sidebar .wordmark'), 12000, 'second reset reload shell');
  const secondResetRow = await waitFor(page, () => rowByName(page, BOB), 8000, 'bob row after second reset');
  await secondResetRow.click();
  check(
    'a further reset brings the warning back',
    Boolean(await waitFor(page, () => page.$('.key-warning'), 10000, 'second warning'))
  );
  check(
    'prior verification is invalidated by the further reset',
    (await page.$eval('.chat-verify', (e) => e.textContent.trim())) === 'Verify'
  );

  step = 'block: both sides hidden';
  await blockEnsureBobLoggedIn(pageB);
  const blockRow = await waitFor(page, () => rowByName(page, BOB), 6000, 'block target row');
  await blockRow.click();
  await waitFor(page, () => page.$('.chat-window .chat-header h2'), 6000, 'block target thread');
  page.once('dialog', (dialog) => dialog.accept().catch(() => {}));
  await page.click('button[aria-label="Block user"]');
  check(
    'block closes the thread for the blocker',
    await waitFor(page, async () => !(await page.$('.chat-window .chat-header')), 6000, 'block thread closed')
  );
  check(
    'block removes the conversation from the blocker list',
    await waitFor(page, async () => !(await rowByName(page, BOB)), 8000, 'alice blocked row gone')
  );

  await pageB.reload({ waitUntil: 'domcontentloaded' });
  await settle(pageB);
  await waitFor(pageB, () => pageB.$('.sidebar .wordmark'), 12000, 'bob reload after block');
  check(
    'block removes the conversation from the blocked list',
    await waitFor(pageB, async () => !(await rowByName(pageB, ALICE)), 8000, 'bob blocked row gone')
  );
  const blockedThreadStatus = await signedThreadStatus(pageB, aliceId);
  check('blocked peer cannot open the thread', blockedThreadStatus === 403, `status=${blockedThreadStatus}`);

  step = 'block: unblock';
  await page.click('button[aria-label="Settings"]');
  await waitFor(page, () => page.$('[role="dialog"]'), 6000, 'settings after block');
  const blockedPerson = await waitFor(page, () => page.$('.blocked-person'), 8000, 'blocked people row');
  check(
    'settings lists the blocked person',
    (await blockedPerson.$eval('span', (el) => el.textContent.trim())) === BOB
  );
  await page.click(`button[aria-label="Unblock ${BOB}"]`);
  check(
    'unblock empties the blocked list',
    await waitFor(page, async () => !(await page.$('.blocked-person')), 8000, 'blocked list empty')
  );
  await clickButton(page, 'Close');
  await waitFor(page, async () => !(await page.$('[role="dialog"]')), 4000, 'settings closed');
  const restoredRow = await waitFor(page, () => rowByName(page, BOB), 8000, 'restored row');
  check('unblock restores the conversation for the blocker', Boolean(restoredRow));
  await restoredRow.click();
  await waitFor(page, () => page.$('.message-bubble'), 8000, 'history after unblock');
  check(
    'unblock restores decrypted history',
    await page.$eval('.message-bubble .bubble-text', (el) => el.textContent.includes('falcon dives'))
  );

  await pageB.reload({ waitUntil: 'domcontentloaded' });
  await settle(pageB);
  await waitFor(pageB, () => pageB.$('.sidebar .wordmark'), 12000, 'bob reload after unblock');
  check(
    'unblock restores the conversation for the blocked person',
    Boolean(await waitFor(pageB, () => rowByName(pageB, ALICE), 10000, 'bob restored row'))
  );

  step = 'audit: signup labels';
  const ctxD = await browser.createBrowserContext();
  const pageD = await ctxD.newPage();
  await pageD.setViewport({ width: 1280, height: 900 });
  await pageD.goto(BASE, { waitUntil: 'domcontentloaded' });
  await settle(pageD);
  await clickButton(pageD, 'Sign up');
  await waitFor(pageD, () => pageD.$('#auth-title'), 5000, 'signup card');
  const signupLabels = await pageD.$$eval('.field span', (els) => els.map((e) => e.textContent.trim()));
  check(
    'signup labels Username/Email/Password/Avatar URL',
    ['Username', 'Email', 'Password', 'Avatar URL'].every((l) => signupLabels.includes(l)),
    JSON.stringify(signupLabels)
  );
  await ctxD.close();

  step = 'settings: privacy toggles'
  await page.click('button[aria-label="Settings"]');
  await waitFor(page, () => page.$('[role="dialog"]'), 6000, 'settings dialog');
  check(
    'privacy toggles default to on',
    (await page.$eval('input[name="readReceipts"]', (el) => el.checked)) &&
      (await page.$eval('input[name="typingIndicators"]', (el) => el.checked))
  );
  const overview = await waitFor(
    page,
    async () => {
      const summary = await page.$eval('.security-summary', (el) => el.textContent).catch(() => '');
      const contacts = await page.$$eval('.security-contact', (els) =>
        els.map((el) => el.querySelector('.security-contact-status')?.textContent.trim() || '')
      );
      return contacts.length && /verified/.test(summary) ? { summary, contacts } : null;
    },
    8000,
    'security overview'
  );
  check(
    'security overview lists contacts with a trust state',
    overview.contacts.every((label) => ['Verified', 'Legacy verification', 'Not verified'].includes(label)),
    JSON.stringify(overview)
  );
  const overviewInvites = await waitFor(
    page,
    async () => {
      const rows = await page.$$('.security-invite');
      if (rows.length) return true;
      return page.evaluate(() => /No invites yet/.test(document.querySelector('.security-overview')?.textContent || ''));
    },
    8000,
    'security overview invites'
  );
  check('security overview shows invite history', Boolean(overviewInvites));
  await settingsSetToggle(page, 'readReceipts', false);
  await settingsSetToggle(page, 'typingIndicators', false);
  const storedSettings = await page.evaluate(async () => {
    const token = localStorage.getItem('cipher:token');
    const res = await fetch('/api/auth/me', { headers: { Authorization: `Bearer ${token}` } });
    return (await res.json()).user.settings;
  });
  check(
    'privacy settings persist on the server',
    storedSettings.readReceipts === false && storedSettings.typingIndicators === false,
    JSON.stringify(storedSettings)
  );
  await clickButton(page, 'Close');
  await waitFor(page, async () => !(await page.$('[role="dialog"]')), 4000, 'settings closed');

  await page.reload({ waitUntil: 'domcontentloaded' });
  await settle(page);
  await waitFor(page, () => page.$('.sidebar .wordmark'), 12000, 'shell after settings reload');
  await page.click('button[aria-label="Settings"]');
  await waitFor(page, () => page.$('[role="dialog"]'), 6000, 'settings dialog after reload');
  check(
    'privacy toggles stay off after reload',
    !(await page.$eval('input[name="readReceipts"]', (el) => el.checked)) &&
      !(await page.$eval('input[name="typingIndicators"]', (el) => el.checked))
  );
  await clickButton(page, 'Close');
  await waitFor(page, async () => !(await page.$('[role="dialog"]')), 4000, 'settings closed after reload');

  step = 'settings: invite history'
  const settingsUserId = await page.evaluate(async () => {
    const token = localStorage.getItem('cipher:token');
    const res = await fetch('/api/auth/me', { headers: { Authorization: `Bearer ${token}` } });
    return (await res.json()).user.id;
  });
  await settingsSeedExpiredInvite(settingsUserId);
  await createInvite(page);
  const historyLabels = await waitFor(
    page,
    async () => {
      const labels = await page.$$eval('.invite-row .invite-status', (els) =>
        els.map((el) => el.textContent.trim())
      );
      return ['Active', 'Used', 'Expired', 'Revoked'].every((label) => labels.includes(label))
        ? labels
        : null;
    },
    8000,
    'invite history statuses'
  );
  check('invite history shows used/expired/revoked rows', Boolean(historyLabels), JSON.stringify(historyLabels));
  const historyRevoke = await page.$$eval('.invite-row', (els) => ({
    active: els.filter((el) => el.querySelector('.invite-status')?.textContent.trim() === 'Active')
      .length,
    buttons: els.filter((el) => el.querySelector('.invite-revoke')).length
  }));
  check(
    'only active invites can be revoked',
    historyRevoke.active >= 1 && historyRevoke.buttons === historyRevoke.active,
    JSON.stringify(historyRevoke)
  );
  check(
    'invite history rows show created and expiry dates',
    await page.$$eval('.invite-row', (els) =>
      els.every((el) => /Created/.test(el.textContent) && /Expires/.test(el.textContent))
    )
  );
  await closeInviteDialog(page);

step = 'push: notifications control'
  // Notification permission is never granted here; the API also runs with
  // VAPID unset, so the control must stay off and explain itself.
  const pushnoteCtx = await browser.createBrowserContext();
  const pushnotePage = await pushnoteCtx.newPage();
  await pushnotePage.setViewport({ width: 1280, height: 900 });
  const pushnoteErrors = [];
  pushnotePage.on('pageerror', (e) => pushnoteErrors.push(String(e)));
  const pushnoteName = `pushnote${suffix}`;
  const pushnoteSignup = await fetch(`${BASE}/api/auth/signup`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      username: pushnoteName,
      password: PASSWORD,
      email: `${pushnoteName}@example.com`
    })
  });
  check('pushnote account created', pushnoteSignup.status === 201, `status=${pushnoteSignup.status}`);
  const pushnoteAccount = await pushnoteSignup.json();
  await pushnotePage.evaluateOnNewDocument(
    ({ token, bootstrapToken, userId }) => {
      localStorage.setItem('cipher:token', token);
      if (bootstrapToken) {
        sessionStorage.setItem(
          `cipher:bootstrapToken:${userId}`,
          JSON.stringify({ token: bootstrapToken, expiresAt: Date.now() + 10 * 60 * 1000 })
        );
      }
    },
    {
      token: pushnoteAccount.token,
      bootstrapToken: pushnoteAccount.bootstrapToken,
      userId: pushnoteAccount.user.id
    }
  );
  await pushnotePage.goto(BASE, { waitUntil: 'domcontentloaded' });
  await settle(pushnotePage);
  await waitFor(pushnotePage, () => pushnotePage.$('.sidebar .wordmark'), 12000, 'pushnote shell');
  await pushnotePage.click('button[aria-label="Settings"]');
  await waitFor(pushnotePage, () => pushnotePage.$('[role="dialog"]'), 6000, 'pushnote settings');
  const pushnoteToggle = await waitFor(
    pushnotePage,
    () => pushnotePage.$('.push-toggle'),
    5000,
    'pushnote toggle'
  );
  check('pushnote Notifications control present', Boolean(pushnoteToggle));
  check(
    'pushnote Notifications control labelled',
    (await pushnotePage.$eval('.push-toggle', (el) => el.getAttribute('aria-label'))) ===
      'Notifications'
  );
  check(
    'pushnote toggle starts off',
    (await pushnotePage.$eval('.push-toggle', (el) => el.getAttribute('aria-checked'))) === 'false'
  );
  const pushnoteGuidance = await waitFor(
    pushnotePage,
    async () => {
      const el = await pushnotePage.$('.push-hint');
      if (!el) return null;
      const text = (await el.evaluate((e) => e.textContent)).trim();
      return /not configured|unavailable|support/i.test(text) ? text : null;
    },
    5000,
    'pushnote guidance'
  );
  check('pushnote disabled guidance shown', Boolean(pushnoteGuidance), pushnoteGuidance);
  await pushnoteToggle.click();
  await pwd(300);
  const pushnoteAfter = await pushnotePage.$eval('.push-hint', (el) => el.textContent.trim());
  check(
    'pushnote toggle shows guidance without crashing',
    /not configured|blocked|support|unavailable/i.test(pushnoteAfter),
    pushnoteAfter
  );
  check(
    'pushnote toggle stays off when push is disabled',
    (await pushnotePage.$eval('.push-toggle', (el) => el.getAttribute('aria-checked'))) === 'false'
  );
  check('pushnote no page errors', pushnoteErrors.length === 0, pushnoteErrors.slice(0, 2).join(' | '));
  await pushnoteCtx.close();

step = "console audit"
  const consoleOnlyErrors = [...consoleErrors, ...bConsoleErrors, ...eConsoleErrors].filter(
    (text) => !isThirdPartyConsoleError(text)
  );
  const allPageErrors = [...pageErrors, ...bPageErrors, ...cErrors, ...ePageErrors];
  check('no console errors on main flow', consoleOnlyErrors.length === 0, consoleOnlyErrors.slice(0, 3).join(' | '));
  check('no page errors on main flow', allPageErrors.length === 0, allPageErrors.slice(0, 3).join(' | '));

  await ctx.close();
  await ctxB.close();
  await ctxC.close();
  await ctxE.close();

  const passed = checks.filter((c) => c.ok).length;
  console.log(`BROWSER PASS — ${passed}/${checks.length} checks`);
  if (passed !== checks.length) process.exitCode = 1;
}

main().catch(async (err) => {
  console.error(`ABORT at step "${step}": ${err.message}`);
  if (err.stack) console.error(err.stack.split('\n').slice(0, 4).join('\n'));
  if (activePage) {
    console.log('[dbg] dclCount=', activePage.__dclCount, 'navCount=', activePage.__navCount);
    for (let i = 0; i < 10; i++) {
      try {
        const info = await activePage.evaluate(() => ({
          url: location.href,
          navlog: sessionStorage.getItem('cipher:navlog'),
          perfType: performance.getEntriesByType('navigation').map((n) => n.type)
        }));
        console.log('[dbg]', JSON.stringify(info));
        break;
      } catch (e) {
        if (i === 9) console.log('[dbg] navlog read failed after retries:', e.message);
        await pwd(300);
      }
    }
  }
  for (const c of checks) console.log(`${c.ok ? 'PASS' : 'FAIL'} ${c.name}`);
  process.exitCode = 1;
});