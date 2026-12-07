import { spawn } from 'node:child_process';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import puppeteer from 'puppeteer-core';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

function portFree(port) {
  return new Promise((resolve) => {
    const probe = net.createServer();
    probe.once('error', () => resolve(false));
    probe.once('listening', () => probe.close(() => resolve(true)));
    probe.listen(port, '127.0.0.1');
  });
}

async function pickPort() {
  if (process.env.API_PORT) return process.env.API_PORT;
  for (let port = 5002; port < 5012; port++) {
    if (await portFree(port)) return String(port);
  }
  throw new Error('No free port between 5002 and 5011');
}

const suffix = Date.now().toString(36);
const ALICE = `alice${suffix}`;
const PASSWORD = 'Secret-1234';
let API_PORT = null;
let BASE = '';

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

function findChrome() {
  if (process.env.CHROMIUM_PATH && fs.existsSync(process.env.CHROMIUM_PATH)) {
    return process.env.CHROMIUM_PATH;
  }
  const dir = `${process.env.HOME}/.cache/puppeteer/chrome`;
  try {
    const versions = fs
      .readdirSync(dir)
      .filter((d) => d.startsWith('linux-'))
      .sort()
      .reverse();
    for (const v of versions) {
      const bin = path.join(dir, v, 'chrome-linux64', 'chrome');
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

async function waitForHealth(port) {
  for (let i = 0; i < 120; i++) {
    try {
      const res = await fetch(`http://localhost:${port}/health`);
      if (res.ok) return true;
    } catch {
      /* not up yet */
    }
    await pwd(250);
  }
  return false;
}

async function typeSafely(page, selector, text) {
  await page.type(selector, text, { delay: 8 });
}

async function signUp(page) {
  await page.goto(BASE, { waitUntil: 'domcontentloaded' });
  await waitFor(page, () => page.$('#auth-title'), 10000, 'auth card');
  await page.evaluate(() => {
    const btn = [...document.querySelectorAll('button')].find((b) =>
      b.textContent.includes('Sign up')
    );
    btn?.click();
  });
  await waitFor(page, () => page.$('input[name="email"]'), 5000, 'signup form');
  await typeSafely(page, 'input[name="username"]', ALICE);
  await typeSafely(page, 'input[name="email"]', `${ALICE}@example.com`);
  await typeSafely(page, 'input[name="password"]', PASSWORD);
  await page.click('button[type="submit"]');
}

async function login(page) {
  await page.goto(BASE, { waitUntil: 'domcontentloaded' });
  await waitFor(page, () => page.$('input[name="username"]'), 10000, 'login form');
  await typeSafely(page, 'input[name="username"]', ALICE);
  await typeSafely(page, 'input[name="password"]', PASSWORD);
  await page.click('button[type="submit"]');
}

let step = 'booting';

async function run(browser) {
  const ctxA = await browser.createBrowserContext();
  const pageA = await ctxA.newPage();
  await pageA.setViewport({ width: 1280, height: 900 });

  step = 'sign up the first device';
  await signUp(pageA);
  await waitFor(pageA, () => pageA.$('.sidebar .wordmark'), 20000, 'first device sidebar');
  check('first device is usable', Boolean(await pageA.$('.sidebar .wordmark')));

  step = 'second browser is pending';
  const ctxB = await browser.createBrowserContext();
  const pageB = await ctxB.newPage();
  await pageB.setViewport({ width: 1280, height: 900 });
  pageB.on('pageerror', (err) => console.log('[new-device error]', err.message));
  await login(pageB);

  const gateText = await waitFor(
    pageB,
    async () => {
      const text = await pageB.evaluate(() => document.body.innerText);
      return text.includes('This device needs approval') ? text : null;
    },
    20000,
    'pending device gate'
  );
  check('second browser shows the pending device gate', Boolean(gateText));
  check(
    'pending device cannot use the chat',
    !(await pageB.$('.sidebar .wordmark')),
    'chat rendered for a pending device'
  );

  step = 'approve the new device from the first device';
  await pageA.click('[data-testid="add-device-button"]');
  await waitFor(pageA, () => pageA.$('[role="dialog"]'), 5000, 'pairing dialog');
  await waitFor(
    pageA,
    () =>
      pageA.evaluate(() =>
        [...document.querySelectorAll('[role="dialog"] button')].some((b) =>
          b.textContent.includes('Start pairing')
        )
      ),
    10000,
    'start pairing button'
  );
  await pageA.evaluate(() => {
    const btn = [...document.querySelectorAll('[role="dialog"] button')].find((b) =>
      b.textContent.includes('Start pairing')
    );
    btn?.click();
  });

  const newCode = await waitFor(
    pageB,
    async () => {
      const el = await pageB.$('.pairing-code');
      return el ? el.evaluate((node) => node.textContent.trim()) : null;
    },
    20000,
    'code shown on the new device'
  );
  const shownCode = await waitFor(
    pageA,
    async () => {
      const el = await pageA.$('[aria-label="Pairing code shown on this device"]');
      return el ? el.evaluate((node) => node.textContent.trim()) : null;
    },
    20000,
    'code shown on the approving device'
  );
  check('both devices derive the same pairing code', newCode === shownCode, `${newCode} != ${shownCode}`);

  const emoji = [...newCode];
  for (let i = 0; i < 7; i++) {
    await pageA.select(`select[aria-label="Code emoji ${i + 1}"]`, emoji[i]);
  }
  await pageA.evaluate(() => {
    const btn = [...document.querySelectorAll('[role="dialog"] button')].find((b) =>
      b.textContent.includes('Approve device')
    );
    btn?.click();
  });

  await waitFor(pageB, () => pageB.$('.sidebar .wordmark'), 25000, 'new device chat');
  check('new device is certified after the bundle', Boolean(await pageB.$('.sidebar .wordmark')));
  await waitFor(
    pageA,
    async () => {
      const text = await pageA.evaluate(() => document.body.innerText);
      return text.includes('Device approved');
    },
    15000,
    'approver ack'
  );
  check('approver sees the key ack', true);
}

async function main() {
  API_PORT = await pickPort();
  BASE = `http://localhost:${API_PORT}`;
  const backend = spawn(process.execPath, ['server.js'], {
    cwd: root,
    env: {
      ...process.env,
      PORT: API_PORT,
      NODE_ENV: 'test',
      MONGODB_URL: `mongodb://127.0.0.1:27017/cipher_browser_multi_${suffix}`,
      FRONTEND_URL: BASE,
      JWT_SECRET: `browser-multi-secret-${suffix}`,
      VAPID_PUBLIC_KEY: '',
      VAPID_PRIVATE_KEY: '',
      VAPID_SUBJECT: ''
    }
  });
  log(backend, 'api');

  if (!(await waitForHealth(API_PORT))) throw new Error('API failed to become healthy');

  const browser = await puppeteer.launch({
    executablePath: EXEC_PATH,
    headless: true,
    args: ['--no-sandbox', '--disable-gpu', '--no-zygote', '--disable-extensions']
  });

  try {
    await run(browser);
    console.log(`BROWSER PASS — ${checks.length}/${checks.length} checks`);
  } catch (err) {
    console.error(`ABORT at step "${step}": ${err.message}`);
    process.exitCode = 1;
  } finally {
    await kill(backend);
    await browser.close();
    for (const c of checks) console.log(`${c.ok ? 'PASS' : 'FAIL'} ${c.name}`);
  }
}

main().catch((err) => {
  console.error(err.stack || err.message);
  process.exitCode = 1;
});
