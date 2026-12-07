import { spawn } from 'node:child_process';
import { generateKeyPairSync, randomBytes } from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import mongoose from 'mongoose';
import puppeteer from 'puppeteer-core';
import { Connection } from '../models/Connection.js';
import { Device } from '../models/Device.js';
import { Message } from '../models/Message.js';
import { User } from '../models/User.js';
import { fingerprint, sealMessage } from '../../frontend/src/lib/crypto.js';
import {
  buildDeviceCert,
  buildDeviceList,
  buildRoleCert,
  generateDeviceKeys,
  generateIdentityKeys
} from '../../frontend/src/lib/deviceCrypto.js';
import { sealMessageV2 } from '../../frontend/src/lib/messageCrypto.js';
import { safetyNumber } from '../../frontend/src/lib/safetyNumber.js';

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

async function login(page, username = ALICE) {
  await page.goto(BASE, { waitUntil: 'domcontentloaded' });
  await waitFor(page, () => page.$('input[name="username"]'), 10000, 'login form');
  await typeSafely(page, 'input[name="username"]', username);
  await typeSafely(page, 'input[name="password"]', PASSWORD);
  await page.click('button[type="submit"]');
}

// A pre-upgrade account: no identity, an activeKey mirror, and no bootstrap
// token (the signup token is discarded and unset). The matching RSA private key
// is injected into the browser only for the migration case.
async function seedLegacyAccount(label) {
  const username = `${label}${suffix}`;
  const res = await fetch(`${BASE}/api/auth/signup`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username, password: PASSWORD })
  });
  if (!res.ok) throw new Error(`legacy signup failed (${res.status})`);
  const data = await res.json();
  const { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const keys = {
    publicKey: publicKey.export({ type: 'spki', format: 'der' }).toString('base64'),
    privateKey: privateKey.export({ type: 'pkcs8', format: 'der' }).toString('base64')
  };
  const legacyFingerprint = await fingerprint(keys.publicKey);

  await mongoose.connect(DB_URL, { serverSelectionTimeoutMS: 4000 });
  await User.updateOne(
    { _id: data.user.id },
    {
      $set: {
        activeKey: { spki: keys.publicKey, fingerprint: legacyFingerprint, updatedAt: new Date() }
      },
      $unset: { bootstrap: 1 }
    }
  );
  await mongoose.disconnect();
  return { username, userId: data.user.id, keys, fingerprint: legacyFingerprint };
}

async function serverState(userId) {
  await mongoose.connect(DB_URL, { serverSelectionTimeoutMS: 4000 });
  const user = await User.findById(userId).lean();
  const devices = await Device.find({ userId }).lean();
  await mongoose.disconnect();
  return {
    hasIdentity: Boolean(user?.identity),
    activeKeyFingerprint: user?.activeKey?.fingerprint ?? null,
    devices: devices.map((device) => ({
      status: device.status,
      messageFingerprint: device.messageFingerprint
    }))
  };
}

async function seedLegacyBrowserKey(page, userId, keys) {
  await page.evaluate(
    async ({ userId, keys }) => {
      await new Promise((resolve, reject) => {
        const req = indexedDB.open('cipher-keys', 2);
        req.onupgradeneeded = () => {
          if (!req.result.objectStoreNames.contains('keys')) {
            req.result.createObjectStore('keys');
          }
        };
        req.onerror = () => reject(req.error);
        req.onsuccess = () => {
          const db = req.result;
          const tx = db.transaction('keys', 'readwrite');
          tx.objectStore('keys').put(keys, `keyPair:${userId}`);
          tx.oncomplete = () => {
            db.close();
            resolve();
          };
          tx.onerror = () => reject(tx.error);
        };
      });
    },
    { userId, keys }
  );
}

async function openConversation(page, peerName) {
  await waitFor(
    page,
    () =>
      page.evaluate((name) => {
        const row = [...document.querySelectorAll('.conv-row')].find((node) =>
          node.textContent.includes(name)
        );
        if (!row) return false;
        row.click();
        return true;
      }, peerName),
    10000,
    `conversation ${peerName} row`
  );
  await waitFor(page, () => page.$('.message-list .message-bubble'), 10000, `conversation ${peerName}`);
}

// Two seeded peers make the display-only message states reachable: one without
// an identity (legacy / quarantined) and one with a full identity and signed
// device list (verified + safety number). No backend endpoint can produce those
// shapes today, so the focused harness writes them straight into the test DB.
async function seedMessagePeers(dbUrl, aliceId, aliceDevice) {
  await mongoose.connect(dbUrl, { serverSelectionTimeoutMS: 4000 });
  const alice = new mongoose.Types.ObjectId(aliceId);
  const createdAt = (offsetMs) => new Date(Date.now() - offsetMs);

  const legacyPeer = await User.create({
    username: `peer${suffix}c`,
    email: `peer${suffix}c@example.com`
  });

  const verifiedPeer = await User.create({
    username: `peer${suffix}d`,
    email: `peer${suffix}d@example.com`
  });
  const verifiedId = String(verifiedPeer._id);
  const identityKeys = await generateIdentityKeys();
  const deviceKeys = await generateDeviceKeys();
  const deviceId = randomBytes(16).toString('hex');
  const masterFingerprint = await fingerprint(identityKeys.master.publicKey);
  const messageFingerprint = await fingerprint(deviceKeys.messageKeys.publicKey);
  const signFingerprint = await fingerprint(deviceKeys.signKeys.publicKey);
  const identity = {
    masterSpki: identityKeys.master.publicKey,
    masterFingerprint,
    selfSigningSpki: identityKeys.selfSigning.publicKey,
    selfSigningFingerprint: await fingerprint(identityKeys.selfSigning.publicKey),
    selfSigningCert: await buildRoleCert(
      'self-signing',
      identityKeys.selfSigning.publicKey,
      identityKeys.master.privateKey,
      verifiedId
    ),
    userSigningSpki: identityKeys.userSigning.publicKey,
    userSigningFingerprint: await fingerprint(identityKeys.userSigning.publicKey),
    userSigningCert: await buildRoleCert(
      'user-signing',
      identityKeys.userSigning.publicKey,
      identityKeys.master.privateKey,
      verifiedId
    )
  };
  const certificate = await buildDeviceCert(
    {
      userId: verifiedId,
      deviceId,
      messageSpki: deviceKeys.messageKeys.publicKey,
      signSpki: deviceKeys.signKeys.publicKey
    },
    identityKeys.selfSigning.privateKey
  );
  const { statement, signature } = await buildDeviceList(
    {
      userId: verifiedId,
      epoch: 1,
      masterFingerprint,
      devices: [
        {
          deviceId,
          messageFingerprint,
          signFingerprint,
          status: 'certified',
          certifiedEpoch: 1
        }
      ]
    },
    identityKeys.master.privateKey
  );
  await User.updateOne(
    { _id: verifiedPeer._id },
    { $set: { identity, deviceList: { statement, signature, epoch: 1 } } }
  );
  await Device.create({
    userId: verifiedPeer._id,
    deviceId,
    name: 'Seeded device',
    messageSpki: deviceKeys.messageKeys.publicKey,
    messageFingerprint,
    signSpki: deviceKeys.signKeys.publicKey,
    signFingerprint,
    certificate,
    status: 'certified',
    certifiedEpoch: 1
  });

  await Connection.create({ a: alice, b: legacyPeer._id });
  await Connection.create({ a: alice, b: verifiedPeer._id });

  const recipient = {
    userId: aliceId,
    deviceId: aliceDevice.deviceId,
    messageSpki: aliceDevice.messageSpki,
    status: 'certified'
  };
  const ids = { senderId: String(legacyPeer._id), recipientId: aliceId };

  const legacy = await sealMessage(
    'Legacy seed message',
    aliceDevice.messageSpki,
    aliceDevice.messageSpki,
    ids
  );
  await Message.create({
    senderId: legacyPeer._id,
    recipientId: alice,
    payload: { forSender: legacy.forSender, forRecipient: legacy.forRecipient },
    keyId: legacy.keyId,
    nonce: legacy.nonce,
    createdAt: createdAt(180000)
  });

  const impostor = await generateDeviceKeys();
  const impostorDeviceId = randomBytes(16).toString('hex');
  const quarantine = await sealMessageV2({
    text: 'Quarantine seed message',
    senderId: String(legacyPeer._id),
    recipientId: aliceId,
    senderDevice: {
      deviceId: impostorDeviceId,
      messageSpki: impostor.messageKeys.publicKey,
      signSpki: impostor.signKeys.publicKey,
      certificate: 'unverifiable',
      selfSigningSpki: 'unverifiable',
      selfSigningCert: 'unverifiable',
      masterFingerprint: '0'.repeat(64)
    },
    devices: [recipient],
    senderEpoch: 1,
    recipientEpoch: 1,
    signPrivateKey: impostor.signKeys.privateKey
  });
  await Message.create({
    senderId: legacyPeer._id,
    recipientId: alice,
    payload: quarantine.payload,
    signature: quarantine.signature,
    nonce: quarantine.nonce,
    senderDeviceId: impostorDeviceId,
    senderEpoch: 1,
    recipientEpoch: 1,
    createdAt: createdAt(120000)
  });

  const senderDevice = {
    deviceId,
    messageSpki: deviceKeys.messageKeys.publicKey,
    signSpki: deviceKeys.signKeys.publicKey,
    certificate,
    selfSigningSpki: identityKeys.selfSigning.publicKey,
    selfSigningCert: identity.selfSigningCert,
    masterFingerprint
  };
  const verified = await sealMessageV2({
    text: 'Verified seed message',
    senderId: verifiedId,
    recipientId: aliceId,
    senderDevice,
    devices: [recipient],
    senderEpoch: 1,
    recipientEpoch: 1,
    signPrivateKey: deviceKeys.signKeys.privateKey
  });
  await Message.create({
    senderId: verifiedPeer._id,
    recipientId: alice,
    payload: verified.payload,
    signature: verified.signature,
    nonce: verified.nonce,
    senderDeviceId: deviceId,
    senderDevice,
    senderEpoch: 1,
    recipientEpoch: 1,
    createdAt: createdAt(60000)
  });

  await mongoose.disconnect();
  return {
    legacyName: legacyPeer.username,
    verifiedName: verifiedPeer.username,
    verifiedPeerId: verifiedId,
    masterFingerprint,
    // Add a second certified device to the peer with a valid MSK signature so
    // the client sees a one-delta "device added" notice, not a block.
    async addDevice(name) {
      await mongoose.connect(dbUrl, { serverSelectionTimeoutMS: 4000 });
      try {
        const peer = await User.findById(verifiedPeer._id).lean();
        const current = peer.deviceList.statement;
        const epoch = current.epoch + 1;
        const keys = await generateDeviceKeys();
        const newId = randomBytes(16).toString('hex');
        const newMessageFp = await fingerprint(keys.messageKeys.publicKey);
        const newSignFp = await fingerprint(keys.signKeys.publicKey);
        const newCert = await buildDeviceCert(
          {
            userId: verifiedId,
            deviceId: newId,
            messageSpki: keys.messageKeys.publicKey,
            signSpki: keys.signKeys.publicKey
          },
          identityKeys.selfSigning.privateKey
        );
        const rows = current.devices.map((entry) => ({
          deviceId: entry.deviceId,
          messageFingerprint: entry.messageFingerprint,
          signFingerprint: entry.signFingerprint,
          status: entry.status,
          certifiedEpoch: entry.certifiedEpoch
        }));
        rows.push({
          deviceId: newId,
          messageFingerprint: newMessageFp,
          signFingerprint: newSignFp,
          status: 'certified',
          certifiedEpoch: epoch
        });
        const built = await buildDeviceList(
          {
            userId: verifiedId,
            epoch,
            masterFingerprint,
            devices: rows
          },
          identityKeys.master.privateKey
        );
        await User.updateOne(
          { _id: verifiedPeer._id },
          {
            $set: {
              deviceList: { statement: built.statement, signature: built.signature, epoch }
            }
          }
        );
        await Device.create({
          userId: verifiedPeer._id,
          deviceId: newId,
          name,
          messageSpki: keys.messageKeys.publicKey,
          messageFingerprint: newMessageFp,
          signSpki: keys.signKeys.publicKey,
          signFingerprint: newSignFp,
          certificate: newCert,
          status: 'certified',
          certifiedEpoch: epoch
        });
        return { deviceId: newId, epoch };
      } finally {
        await mongoose.disconnect();
      }
    }
  };
}

// A peer with no account identity, plus a legacy message sealed to one specific
// device. A fresh device whose profile carries no identity must still label the
// plaintext "legacy — not sender-authenticated".
async function seedLegacyPeerForDevice(dbUrl, aliceId, deviceId, text) {
  await mongoose.connect(dbUrl, { serverSelectionTimeoutMS: 4000 });
  try {
    const target = await Device.findOne({ userId: aliceId, deviceId }).lean();
    if (!target) throw new Error('No target device for the legacy seed');
    const peer = await User.create({
      username: `peer${suffix}e`,
      email: `peer${suffix}e@example.com`
    });
    await Connection.create({ a: new mongoose.Types.ObjectId(aliceId), b: peer._id });
    const sender = generateKeyPairSync('rsa', { modulusLength: 2048 });
    const senderSpki = sender.publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
    const sealed = await sealMessage(text, senderSpki, target.messageSpki, {
      senderId: String(peer._id),
      recipientId: aliceId
    });
    await Message.create({
      senderId: peer._id,
      recipientId: new mongoose.Types.ObjectId(aliceId),
      payload: { forSender: sealed.forSender, forRecipient: sealed.forRecipient },
      keyId: sealed.keyId,
      nonce: sealed.nonce,
      createdAt: new Date()
    });
    return peer.username;
  } finally {
    await mongoose.disconnect();
  }
}

async function latestMessageKeys(senderId, recipientId) {
  await mongoose.connect(DB_URL, { serverSelectionTimeoutMS: 4000 });
  try {
    const message = await Message.findOne({ senderId, recipientId })
      .sort({ createdAt: -1, _id: -1 })
      .lean();
    return (message?.payload?.keys ?? []).map((key) => key.deviceId);
  } finally {
    await mongoose.disconnect();
  }
}

async function peerTrustFields(peerId) {
  await mongoose.connect(DB_URL, { serverSelectionTimeoutMS: 4000 });
  try {
    const peer = await User.findById(peerId).select('identity deviceList').lean();
    return { identity: peer?.identity ?? null, deviceList: peer?.deviceList ?? null };
  } finally {
    await mongoose.disconnect();
  }
}

async function setPeerTrustFields(peerId, { identity, deviceList }) {
  await mongoose.connect(DB_URL, { serverSelectionTimeoutMS: 4000 });
  try {
    const set = {};
    const unset = {};
    if (identity) set.identity = identity;
    else unset.identity = 1;
    if (deviceList) set.deviceList = deviceList;
    else unset.deviceList = 1;
    const update = {};
    if (Object.keys(set).length) update.$set = set;
    if (Object.keys(unset).length) update.$unset = unset;
    await User.updateOne({ _id: peerId }, update);
  } finally {
    await mongoose.disconnect();
  }
}

let step = 'booting';
let DB_URL = '';

async function run(browser) {
  const ctxA = await browser.createBrowserContext();
  const pageA = await ctxA.newPage();
  await pageA.setViewport({ width: 1280, height: 900 });
  pageA.on('pageerror', (err) => console.log('[device error]', err.message));

  step = 'a legacy account with its old key migrates';
  const legacyMigrate = await seedLegacyAccount('legacym');
  const ctxC = await browser.createBrowserContext();
  const pageC = await ctxC.newPage();
  await pageC.setViewport({ width: 1280, height: 900 });
  pageC.on('pageerror', (err) => console.log('[legacy error]', err.message));
  await pageC.goto(BASE, { waitUntil: 'domcontentloaded' });
  await waitFor(pageC, () => pageC.$('input[name="username"]'), 10000, 'legacy login form');
  await seedLegacyBrowserKey(pageC, legacyMigrate.userId, legacyMigrate.keys);
  await login(pageC, legacyMigrate.username);
  await waitFor(pageC, () => pageC.$('.sidebar .wordmark'), 25000, 'legacy migrated chat');
  check('a legacy account with its old key reaches the chat', Boolean(await pageC.$('.sidebar .wordmark')));
  check('a migrated legacy account never sees the removed-device screen', !(await pageC.$('.device-blocked')));
  const migrated = await serverState(legacyMigrate.userId);
  check('a legacy account migrates to an identity', migrated.hasIdentity);
  check(
    'migration keeps the original legacy key',
    migrated.activeKeyFingerprint === legacyMigrate.fingerprint
  );
  const migratedDevice = migrated.devices.find((device) => device.status === 'certified');
  check(
    'migration certifies the original key as the first device',
    migratedDevice?.messageFingerprint === legacyMigrate.fingerprint
  );
  await ctxC.close();

  step = 'a fresh browser without the legacy key offers reset';
  const legacyLost = await seedLegacyAccount('legacyx');
  const ctxD = await browser.createBrowserContext();
  const pageD = await ctxD.newPage();
  await pageD.setViewport({ width: 1280, height: 900 });
  pageD.on('pageerror', (err) => console.log('[lost-key error]', err.message));
  await pageD.goto(BASE, { waitUntil: 'domcontentloaded' });
  await waitFor(pageD, () => pageD.$('input[name="username"]'), 10000, 'lost-key login form');
  await login(pageD, legacyLost.username);
  const blockedText = await waitFor(
    pageD,
    async () => {
      const text = await pageD.evaluate(
        () => document.querySelector('.device-blocked')?.innerText || ''
      );
      return text.includes('Reset identity') ? text : null;
    },
    25000,
    'lost-key reset screen'
  );
  check('a fresh browser without the old key cannot bootstrap', Boolean(blockedText));
  check(
    'the lost-key screen warns that contacts must re-verify',
    /contacts must re-verify/i.test(blockedText),
    blockedText
  );
  check('the lost-key screen never renders the chat', !(await pageD.$('.sidebar .wordmark')));
  const failed = await serverState(legacyLost.userId);
  check('a failed bootstrap leaves no identity behind', !failed.hasIdentity);
  check(
    'a failed bootstrap never replaces the legacy key',
    failed.activeKeyFingerprint === legacyLost.fingerprint
  );
  check(
    'a failed bootstrap leaves the new device pending',
    failed.devices.some((device) => device.status === 'pending')
  );

  step = 'the lost-key screen completes the reset';
  await pageD.evaluate(() => {
    [...document.querySelectorAll('.device-blocked button')]
      .find((button) => button.textContent.trim() === 'Reset identity')
      ?.click();
  });
  await waitFor(pageD, () => pageD.$('#reset-title'), 5000, 'reset dialog from the lost-key screen');
  await typeSafely(pageD, 'input[name="resetPassword"]', PASSWORD);
  await typeSafely(pageD, 'input[name="confirmUsername"]', legacyLost.username);
  await pageD.click('.reset-confirm');
  await waitFor(pageD, () => pageD.$('.sidebar .wordmark'), 25000, 'chat after the reset');
  check(
    'reset from the lost-key screen certifies this browser',
    Boolean(await pageD.$('.sidebar .wordmark'))
  );
  const resetState = await serverState(legacyLost.userId);
  check('reset from the lost-key screen stores a new identity', resetState.hasIdentity);
  check(
    'reset from the lost-key screen retires the legacy key',
    resetState.activeKeyFingerprint !== legacyLost.fingerprint
  );
  await ctxD.close();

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
  await pageA.click('button[aria-label="Settings"]');
  await waitFor(pageA, () => pageA.$('.devices-panel'), 5000, 'devices panel');
  await pageA.click('.add-device');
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
      return el ? el.evaluate((node) => node.getAttribute('aria-label')) : null;
    },
    20000,
    'code shown on the new device'
  );
  check('new device displays a seven-emoji code', Boolean(newCode), 'no pairing code');

  const emoji = newCode.replace('Pairing code: ', '').trim().split(/\s+/);
  check('pairing code has seven symbols', emoji.length === 7);
  for (let i = 0; i < 7; i++) {
    await pageA.select(`select[aria-label="Code emoji ${i + 1}"]`, emoji[i]);
  }

  step = 'a server key swap after the code was shown aborts certification';
  const rogueMessageSpki = generateKeyPairSync('rsa', { modulusLength: 2048 })
    .publicKey.export({ type: 'spki', format: 'der' })
    .toString('base64');
  const rogueSignSpki = generateKeyPairSync('ec', { namedCurve: 'P-256' })
    .publicKey.export({ type: 'spki', format: 'der' })
    .toString('base64');
  let certifyAttempts = 0;
  let swappedPending = false;
  const swapHandler = async (req) => {
    try {
      if (req.method() === 'POST' && req.url().includes('/certify')) certifyAttempts += 1;
      if (
        req.method() === 'GET' &&
        req.url().endsWith('/api/devices') &&
        !swappedPending
      ) {
        swappedPending = true;
        const original = await fetch(req.url(), { headers: req.headers() });
        const data = await original.json();
        for (const device of data.devices ?? []) {
          if (device.status === 'pending') {
            device.messageSpki = rogueMessageSpki;
            device.signSpki = rogueSignSpki;
          }
        }
        await req.respond({
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify(data)
        });
        return;
      }
      await req.continue();
    } catch {
      await req.continue().catch(() => {});
    }
  };
  await pageA.setRequestInterception(true);
  pageA.on('request', swapHandler);
  await pageA.evaluate(() => {
    const btn = [...document.querySelectorAll('[role="dialog"] button')].find((b) =>
      b.textContent.includes('Approve device')
    );
    btn?.click();
  });
  const swapError = await waitFor(
    pageA,
    () => pageA.$eval('.pairing-dialog [role="alert"]', (node) => node.textContent.trim()).catch(() => null),
    8000,
    'key-swap refusal'
  );
  pageA.off('request', swapHandler);
  await pageA.setRequestInterception(false);
  check('a swapped pending key is refused', /key changed/i.test(swapError), swapError);
  check('no certify request follows a swapped key', certifyAttempts === 0, String(certifyAttempts));
  const afterSwap = await fetch(`${BASE}/api/devices`, {
    headers: { Authorization: `Bearer ${await pageA.evaluate(() => localStorage.getItem('cipher:token'))}` }
  }).then((res) => res.json());
  const afterSwapTarget = afterSwap.devices.find((device) => device.status === 'pending');
  check(
    'the rogue keys never reach the device list',
    Boolean(afterSwapTarget) &&
      afterSwapTarget.messageSpki !== rogueMessageSpki &&
      afterSwapTarget.signSpki !== rogueSignSpki
  );

  await pageA.evaluate(() => {
    const btn = [...document.querySelectorAll('[role="dialog"] button')].find((b) =>
      b.textContent.includes('Approve device')
    );
    btn?.click();
  });

  await waitFor(pageB, () => pageB.$('.sidebar .wordmark'), 25000, 'new device chat');
  check('new device is certified after the bundle', Boolean(await pageB.$('.sidebar .wordmark')));
  const bDevice = await pageB.evaluate(async () => {
    const token = localStorage.getItem('cipher:token');
    const me = await fetch('/api/auth/me', { headers: { Authorization: `Bearer ${token}` } }).then(
      (res) => res.json()
    );
    const state = await new Promise((resolve, reject) => {
      const open = indexedDB.open('cipher-keys', 2);
      open.onerror = () => reject(open.error);
      open.onsuccess = () => {
        const db = open.result;
        const req = db.transaction('keys', 'readonly').objectStore('keys').get(`device:${me.user.id}`);
        req.onsuccess = () => resolve(req.result);
        req.onerror = () => reject(req.error);
      };
    });
    return { deviceId: state.deviceId, messageSpki: state.messageKeys.publicKey };
  });
  check('the new device exposes only its public key for seeding', Boolean(bDevice.deviceId && bDevice.messageSpki));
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

  step = 'device list shows both certified devices';
  if (await pageA.$('.pairing-dialog')) {
    await pageA.click('button[aria-label="Close add-device dialog"]');
    await waitFor(
      pageA,
      () => pageA.evaluate(() => !document.querySelector('.pairing-dialog')),
      4000,
      'pairing dialog closed'
    );
  }
  if (!(await pageA.$('.devices-panel'))) {
    await pageA.click('button[aria-label="Settings"]');
    await waitFor(pageA, () => pageA.$('.devices-panel'), 5000, 'devices panel');
  }
  const deviceRows = await waitFor(
    pageA,
    async () => {
      const rows = await pageA.$$eval('.device-row', (nodes) =>
        nodes.map((node) => ({ text: node.innerText, current: node.classList.contains('is-current') }))
      );
      return rows.length >= 2 ? rows : null;
    },
    10000,
    'device rows'
  );
  check('settings lists both certified devices', deviceRows.length === 2, JSON.stringify(deviceRows));
  check(
    'exactly one device is marked as current',
    deviceRows.filter((row) => row.current).length === 1
  );
  check(
    'device rows show certified status',
    deviceRows.every((row) => /certified/i.test(row.text)),
    JSON.stringify(deviceRows)
  );

  step = 'reset identity dialog';
  await pageA.evaluate(() => {
    [...document.querySelectorAll('.devices-panel button')]
      .find((button) => button.textContent.trim() === 'Reset identity')
      ?.click();
  });
  await waitFor(pageA, () => pageA.$('#reset-title'), 5000, 'reset identity dialog');
  const resetText = await pageA.evaluate(() => document.querySelector('#reset-title')?.closest('[role="dialog"]')?.innerText || '');
  check('reset dialog is present', Boolean(resetText));
  check('reset dialog warns contacts must re-verify', /re-verify/i.test(resetText), resetText);
  check(
    'reset dialog requires the username typed back',
    Boolean(await pageA.$('input[name="confirmUsername"]'))
  );
  await pageA.keyboard.press('Escape');
  await waitFor(pageA, () => pageA.evaluate(() => !document.querySelector('#reset-title')), 4000, 'reset dialog closed');
  await pageA.keyboard.press('Escape');
  await waitFor(pageA, () => pageA.evaluate(() => !document.querySelector('[role="dialog"]')), 4000, 'settings closed');

  step = 'seed peer message states';
  const token = await pageA.evaluate(() => localStorage.getItem('cipher:token'));
  const me = await (await fetch(`${BASE}/api/auth/me`, { headers: { Authorization: `Bearer ${token}` } })).json();
  const ownProfile = await (
    await fetch(`${BASE}/api/users/${me.user.id}`, { headers: { Authorization: `Bearer ${token}` } })
  ).json();
  const ownDevices = await (
    await fetch(`${BASE}/api/devices`, { headers: { Authorization: `Bearer ${token}` } })
  ).json();
  const ownDevice = ownDevices.devices.find((device) => device.status === 'certified');
  check('a certified device remains available for seeding', Boolean(ownDevice));
  const seeded = await seedMessagePeers(DB_URL, me.user.id, ownDevice);
  await pageA.evaluate(
    ({ userId, peerId }) => {
      // A pre-upgrade verification entry is keyed by the old activeKey, never
      // by the account identity.
      localStorage.setItem(`cipher:verified:${userId}:${peerId}`, 'f'.repeat(64));
    },
    { userId: me.user.id, peerId: seeded.verifiedPeerId }
  );
  await pageA.reload({ waitUntil: 'domcontentloaded' });
  await waitFor(pageA, () => pageA.$('.sidebar .wordmark'), 20000, 'sidebar after reload');

  step = 'legacy and quarantined message states';
  await openConversation(pageA, seeded.legacyName);
  const legacyThread = await pageA.evaluate(() => document.querySelector('.message-list')?.innerText || '');
  check(
    'legacy message is labelled not sender-authenticated',
    legacyThread.includes('legacy — not sender-authenticated'),
    legacyThread
  );
  check(
    'quarantined text is not rendered before the reveal',
    !legacyThread.includes('Quarantine seed message'),
    legacyThread
  );
  check('quarantine offers an explicit reveal', Boolean(await pageA.$('.quarantine-reveal')));
  await pageA.click('.quarantine-reveal');
  const revealedThread = await waitFor(
    pageA,
    async () => {
      const text = await pageA.evaluate(() => document.querySelector('.message-list')?.innerText || '');
      return text.includes('Quarantine seed message') ? text : null;
    },
    5000,
    'revealed quarantine text'
  );
  check(
    'revealed quarantine text warns it is unverified',
    revealedThread.includes('sender could not be verified'),
    revealedThread
  );

  step = 'MSK safety number and verified message';
  await openConversation(pageA, seeded.verifiedName);
  const verifiedThread = await pageA.evaluate(() => document.querySelector('.message-list')?.innerText || '');
  check('verified message carries a verified-device badge', verifiedThread.includes('verified device'));
  await pageA.click('.chat-verify');
  await waitFor(pageA, () => pageA.$('.safety-dialog .safety-number'), 5000, 'safety dialog');
  const shownNumber = await pageA.$eval('.safety-number', (node) => node.textContent.trim());
  const expectedNumber = await safetyNumber(
    ownProfile.user.identity.masterFingerprint,
    seeded.masterFingerprint
  );
  check('safety number is derived from the two account identities', shownNumber === expectedNumber, `${shownNumber} != ${expectedNumber}`);
  const safetyText = await pageA.evaluate(() => document.querySelector('.safety-dialog')?.innerText || '');
  check('safety dialog labels the account identities', /account identity/i.test(safetyText), safetyText);
  check(
    'old verification is noted but not carried over',
    /verified this device before the upgrade/i.test(safetyText) &&
      (await pageA.$eval('.chat-verify', (node) => node.textContent.trim())) === 'Verify'
  );
  await pageA.click('.safety-verify');
  await waitFor(
    pageA,
    () => pageA.evaluate(() => document.querySelector('.chat-verify')?.textContent.trim() === 'Verified'),
    5000,
    'verified chip after confirming the MSK'
  );
  const syncedRow = await waitFor(
    pageA,
    async () => {
      const token = await pageA.evaluate(() => localStorage.getItem('cipher:token'));
      const data = await (
        await fetch(`${BASE}/api/verifications`, { headers: { Authorization: `Bearer ${token}` } })
      ).json();
      return (data.verifications ?? []).find(
        (row) => String(row.peerId) === seeded.verifiedPeerId
      ) || null;
    },
    10000,
    'synced verification row'
  );
  check(
    'verification uploads a USK signature for the pinned peer',
    syncedRow.peerMasterFingerprint === seeded.masterFingerprint &&
      /^[0-9a-f]{32}$/.test(syncedRow.signerDeviceId) &&
      typeof syncedRow.signature === 'string' &&
      syncedRow.signature.length > 0,
    JSON.stringify(syncedRow)
  );
  await pageA.click('.safety-dialog button[aria-label="Close"]');
  await waitFor(pageA, () => pageA.evaluate(() => !document.querySelector('.safety-dialog')), 4000, 'safety dialog closed');
  await pageA.click('.chat-verify');
  await waitFor(pageA, () => pageA.$('.safety-dialog .safety-number'), 5000, 'safety dialog reopened');
  const reverifiedText = await pageA.evaluate(
    () => document.querySelector('.safety-dialog')?.innerText || ''
  );
  check(
    'the pre-upgrade note is gone after verifying the new MSK',
    !/verified this device before the upgrade/i.test(reverifiedText),
    reverifiedText
  );
  await pageA.click('.safety-dialog button[aria-label="Close"]');
  await waitFor(pageA, () => pageA.evaluate(() => !document.querySelector('.safety-dialog')), 4000, 'safety dialog closed');

  step = 'old messages are locked on the new device';
  await pageB.reload({ waitUntil: 'domcontentloaded' });
  await waitFor(pageB, () => pageB.$('.sidebar .wordmark'), 20000, 'new device shell before history');
  await openConversation(pageB, seeded.verifiedName);
  await waitFor(
    pageB,
    () =>
      pageB.$$eval(
        '.message-bubble .bubble-text',
        (nodes) => nodes.length >= 1 && nodes.every((node) => !node.textContent.includes('decrypting'))
      ),
    10000,
    'locked bubbles on the new device'
  );
  const oldOnB = await pageB.evaluate(() => ({
    texts: [...document.querySelectorAll('.message-bubble .bubble-text')].map((node) => node.textContent),
    html: document.querySelector('.message-list')?.innerHTML || ''
  }));
  check('the new device lists the shared history', oldOnB.texts.length >= 1, String(oldOnB.texts.length));
  check(
    'every pre-approval message is locked on the new device',
    oldOnB.texts.every((text) => text.includes('encrypted for a different device')),
    JSON.stringify(oldOnB.texts)
  );
  check(
    'no pre-approval plaintext reaches the new device',
    !oldOnB.html.includes('Verified seed message') && !oldOnB.html.includes('Legacy seed message') && !oldOnB.html.includes('Quarantine seed message')
  );

  step = 'new messages are readable on the new device';
  const afterApproval = `after approval ${suffix}`;
  await typeSafely(pageA, 'textarea[name="message"]', afterApproval);
  await pageA.click('.send-btn');
  await waitFor(
    pageA,
    () =>
      pageA.evaluate(
        (text) => [...document.querySelectorAll('.bubble-text')].some((node) => node.textContent.includes(text)),
        afterApproval
      ),
    10000,
    'sender bubble after approval'
  );
  const readOnNewDevice = await waitFor(
    pageB,
    () =>
      pageB.evaluate((text) => {
        const bubble = [...document.querySelectorAll('.message-bubble')].find((node) =>
          node.textContent.includes(text)
        );
        return bubble ? bubble.dataset.authenticity : null;
      }, afterApproval),
    12000,
    'new message on the new device'
  );
  check('a message sent after approval reaches the new device', readOnNewDevice === 'verified', String(readOnNewDevice));

  step = 'a certified device that lost the identity bundle still sends';
  await pageB.evaluate(async (userId) => {
    await new Promise((resolve, reject) => {
      const open = indexedDB.open('cipher-keys', 2);
      open.onerror = () => reject(open.error);
      open.onsuccess = () => {
        const db = open.result;
        const tx = db.transaction('keys', 'readwrite');
        const store = tx.objectStore('keys');
        const req = store.get(`device:${userId}`);
        req.onsuccess = () => {
          store.put({ ...req.result, identityKeys: null, identityPublic: null }, `device:${userId}`);
        };
        tx.oncomplete = () => {
          db.close();
          resolve();
        };
        tx.onerror = () => reject(tx.error);
      };
    });
  }, me.user.id);
  await pageB.reload({ waitUntil: 'domcontentloaded' });
  await waitFor(pageB, () => pageB.$('.sidebar .wordmark'), 20000, 'bundleless device shell');
  const bundleless = await pageB.evaluate(async (userId) => {
    const state = await new Promise((resolve, reject) => {
      const open = indexedDB.open('cipher-keys', 2);
      open.onerror = () => reject(open.error);
      open.onsuccess = () => {
        const db = open.result;
        const req = db.transaction('keys', 'readonly').objectStore('keys').get(`device:${userId}`);
        req.onsuccess = () => resolve(req.result);
        req.onerror = () => reject(req.error);
      };
    });
    return { identityKeys: state.identityKeys, status: state.status };
  }, me.user.id);
  check('a certified device without the bundle invents no identity keys', bundleless.identityKeys === null, JSON.stringify(bundleless));
  check('the bundleless device is still certified', bundleless.status === 'certified');
  await openConversation(pageB, seeded.verifiedName);
  const bundlelessText = `bundleless send ${suffix}`;
  await typeSafely(pageB, 'textarea[name="message"]', bundlelessText);
  await pageB.click('.send-btn');
  await waitFor(
    pageB,
    () =>
      pageB.evaluate(
        (text) => [...document.querySelectorAll('.bubble-text')].some((node) => node.textContent.includes(text)),
        bundlelessText
      ),
    12000,
    'bundleless send bubble'
  );
  const receivedFromBundleless = await waitFor(
    pageA,
    () =>
      pageA.evaluate((text) => {
        const bubble = [...document.querySelectorAll('.message-bubble')].find((node) =>
          node.textContent.includes(text)
        );
        return bubble ? bubble.dataset.authenticity : null;
      }, bundlelessText),
    12000,
    'bundleless message on the peer'
  );
  check('a bundleless certified device sends a verifiable message', receivedFromBundleless === 'verified', String(receivedFromBundleless));

  step = 'legacy label on a fresh device without a peer identity';
  const freshLegacyName = await seedLegacyPeerForDevice(
    DB_URL,
    me.user.id,
    bDevice.deviceId,
    `legacy fresh ${suffix}`
  );
  await pageB.reload({ waitUntil: 'domcontentloaded' });
  await waitFor(pageB, () => pageB.$('.sidebar .wordmark'), 20000, 'new device shell before legacy check');
  await openConversation(pageB, freshLegacyName);
  await waitFor(
    pageB,
    () =>
      pageB.$$eval(
        '.message-bubble .bubble-text',
        (nodes, text) => nodes.some((node) => node.textContent.includes(text)),
        `legacy fresh ${suffix}`
      ),
    10000,
    'legacy plaintext on the new device'
  );
  const freshLegacy = await pageB.evaluate(() => document.querySelector('.message-list')?.innerText || '');
  check('a legacy message decrypts on a fresh device', freshLegacy.includes(`legacy fresh ${suffix}`), freshLegacy);
  check(
    'a legacy message is labelled not sender-authenticated when the profile has no identity',
    freshLegacy.includes('legacy — not sender-authenticated'),
    freshLegacy
  );
  check('a legacy message is never shown as a verified device', !/verified device/i.test(freshLegacy), freshLegacy);

  step = 'peer adds a device without blocking the sender';
  const peerAdded = await seeded.addDevice('Seeded second device');
  check('the peer list advances exactly one epoch', peerAdded.epoch === 2, String(peerAdded.epoch));
  await pageA.reload({ waitUntil: 'domcontentloaded' });
  await waitFor(pageA, () => pageA.$('.sidebar .wordmark'), 20000, 'sidebar after peer device add');
  await openConversation(pageA, seeded.verifiedName);
  const peerNotice = await waitFor(
    pageA,
    () => pageA.$eval('.peer-notice', (node) => node.textContent.trim()).catch(() => null),
    8000,
    'peer device add notice'
  );
  check('a peer device addition shows an informational notice', /added a device/i.test(peerNotice), peerNotice);
  check('a peer device addition does not raise a key warning', !(await pageA.$('.key-warning')));
  const afterPeerAdd = `after peer device ${suffix}`;
  await typeSafely(pageA, 'textarea[name="message"]', afterPeerAdd);
  await pageA.click('.send-btn');
  await waitFor(
    pageA,
    () =>
      pageA.evaluate(
        (text) => [...document.querySelectorAll('.bubble-text')].some((node) => node.textContent.includes(text)),
        afterPeerAdd
      ),
    10000,
    'send after peer device add'
  );
  check('sending continues after the peer adds a device', !(await pageA.$('.composer-error')));

  step = 'malicious identity downgrade is blocked';
  const savedTrust = await peerTrustFields(seeded.verifiedPeerId);
  check('the peer identity was available before the downgrade', Boolean(savedTrust.identity && savedTrust.deviceList));
  await setPeerTrustFields(seeded.verifiedPeerId, { identity: null, deviceList: null });
  await pageA.reload({ waitUntil: 'domcontentloaded' });
  await waitFor(pageA, () => pageA.$('.sidebar .wordmark'), 20000, 'sidebar during downgrade');
  await openConversation(pageA, seeded.verifiedName);
  check(
    'a server that drops the peer identity after it was seen raises a warning',
    Boolean(await waitFor(pageA, () => pageA.$('.key-warning'), 8000, 'downgrade warning'))
  );
  const postsBeforeDowngrade = [];
  const downgradeListener = (req) => {
    if (req.method() === 'POST' && req.url().includes(`/api/messages/${seeded.verifiedPeerId}`)) {
      postsBeforeDowngrade.push(req.url());
    }
  };
  pageA.on('request', downgradeListener);
  await typeSafely(pageA, 'textarea[name="message"]', `downgrade probe ${suffix}`);
  await pageA.click('.send-btn');
  const downgradeError = await waitFor(
    pageA,
    () => pageA.$eval('.composer-error', (node) => node.textContent.trim()).catch(() => null),
    8000,
    'downgrade send error'
  );
  pageA.off('request', downgradeListener);
  check('the downgrade blocks sending', /identity is missing/i.test(downgradeError), downgradeError);
  check('the downgrade never produces a legacy send', postsBeforeDowngrade.length === 0, JSON.stringify(postsBeforeDowngrade));
  await setPeerTrustFields(seeded.verifiedPeerId, savedTrust);
  await pageA.reload({ waitUntil: 'domcontentloaded' });
  await waitFor(pageA, () => pageA.$('.sidebar .wordmark'), 20000, 'sidebar after downgrade restore');
  await openConversation(pageA, seeded.verifiedName);
  check('restoring the identity clears the downgrade warning', !(await pageA.$('.key-warning')));

  step = 'revoke the other device';
  await pageA.click('button[aria-label="Settings"]');
  await waitFor(pageA, () => pageA.$('.devices-panel'), 5000, 'devices panel for revoke');
  await pageA.evaluate(() => {
    const other = [...document.querySelectorAll('.device-row')].find(
      (node) => !node.classList.contains('is-current')
    );
    other?.querySelector('.device-revoke')?.click();
  });
  await waitFor(
    pageA,
    () =>
      pageA.evaluate(() =>
        [...document.querySelectorAll('.device-row')].some((node) =>
          /revoked/i.test(node.innerText)
        )
      ),
    15000,
    'revoked device row'
  );
  check('revoking a device shows it as revoked', true);

  step = 'a revoked device is shut out of the chat';
  const removedText = await waitFor(
    pageB,
    async () => {
      const text = await pageB.evaluate(
        () => document.querySelector('.device-blocked')?.innerText || ''
      );
      return /this device was removed/i.test(text) ? text : null;
    },
    15000,
    'revoked device screen'
  );
  check('a revoked device sees the removed message', Boolean(removedText));
  check('a revoked device never sees the chat', !(await pageB.$('.sidebar .wordmark')));
  check(
    'the removed screen offers sign-in and reset',
    /sign in again/i.test(removedText) && /reset identity/i.test(removedText)
  );

  step = 'revocation stops receipt of new messages';
  await pageA.keyboard.press('Escape');
  await waitFor(pageA, () => pageA.evaluate(() => !document.querySelector('[role="dialog"]')), 4000, 'settings closed after revoke');
  await openConversation(pageA, seeded.verifiedName);
  const afterRevoke = `after revoke ${suffix}`;
  await typeSafely(pageA, 'textarea[name="message"]', afterRevoke);
  await pageA.click('.send-btn');
  await waitFor(
    pageA,
    () =>
      pageA.evaluate(
        (text) => [...document.querySelectorAll('.bubble-text')].some((node) => node.textContent.includes(text)),
        afterRevoke
      ),
    10000,
    'send after revoke'
  );
  const copyIds = await latestMessageKeys(me.user.id, seeded.verifiedPeerId);
  check('new message copies include the sending device', copyIds.includes(ownDevice.deviceId), JSON.stringify(copyIds));
  check('new message copies exclude the revoked device', !copyIds.includes(bDevice.deviceId), JSON.stringify(copyIds));
  await pageB.reload({ waitUntil: 'domcontentloaded' });
  await waitFor(
    pageB,
    () => pageB.evaluate(() => /this device was removed/i.test(document.querySelector('.device-blocked')?.innerText || '')),
    15000,
    'revoked gate after reload'
  );
  check('revocation survives a reload', true);

  step = 'identity reset applies the fresh device';
  await pageA.click('button[aria-label="Settings"]');
  await waitFor(pageA, () => pageA.$('.devices-panel'), 5000, 'devices panel for reset');
  const beforeReset = await pageA.evaluate(() => ({
    identity: document.querySelector('[aria-label="Your identity fingerprint"]')?.textContent.trim() || '',
    token: localStorage.getItem('cipher:token')
  }));
  check('the account identity fingerprint is shown before reset', Boolean(beforeReset.identity));
  const beforeResetDevices = await (
    await fetch(`${BASE}/api/devices`, {
      headers: { Authorization: `Bearer ${beforeReset.token}` }
    })
  ).json();
  const beforeResetDevice = beforeResetDevices.devices.find((device) => device.status === 'certified');
  check('one certified device before reset', Boolean(beforeResetDevice));
  await pageA.evaluate(() => {
    [...document.querySelectorAll('.devices-panel button')]
      .find((button) => button.textContent.trim() === 'Reset identity')
      ?.click();
  });
  await waitFor(pageA, () => pageA.$('#reset-title'), 5000, 'reset dialog');
  await typeSafely(pageA, 'input[name="resetPassword"]', PASSWORD);
  await typeSafely(pageA, 'input[name="confirmUsername"]', ALICE);
  await pageA.click('.reset-confirm');
  await waitFor(
    pageA,
    () => pageA.evaluate(() => !document.querySelector('#reset-title')),
    20000,
    'reset complete'
  );
  const afterResetRows = await waitFor(
    pageA,
    async () => {
      const rows = await pageA.$$eval('.device-row', (nodes) =>
        nodes.map((node) => ({ text: node.innerText, current: node.classList.contains('is-current') }))
      );
      return rows.some((row) => /revoked/i.test(row.text)) ? rows : null;
    },
    15000,
    'device rows after reset'
  );
  check(
    'reset leaves exactly one certified device',
    afterResetRows.filter((row) => /certified/i.test(row.text)).length === 1,
    JSON.stringify(afterResetRows)
  );
  check(
    'reset revokes the other devices',
    afterResetRows.some((row) => /revoked/i.test(row.text)),
    JSON.stringify(afterResetRows)
  );
  check(
    'the fresh device is the current certified device after reset',
    afterResetRows.filter((row) => row.current).length === 1 &&
      /certified/i.test(afterResetRows.find((row) => row.current).text),
    JSON.stringify(afterResetRows)
  );

  const afterReset = await waitFor(
    pageA,
    async () => {
      const identity = await pageA.evaluate(
        () => document.querySelector('[aria-label="Your identity fingerprint"]')?.textContent.trim() || ''
      );
      return identity && identity !== beforeReset.identity ? identity : null;
    },
    10000,
    'identity fingerprint changed by reset'
  );
  check('reset changes the account identity fingerprint', afterReset !== beforeReset.identity);
  const afterResetToken = await pageA.evaluate(() => localStorage.getItem('cipher:token'));
  check('reset replaces the session token', afterResetToken !== beforeReset.token);
  const afterResetDevices = await (
    await fetch(`${BASE}/api/devices`, {
      headers: { Authorization: `Bearer ${afterResetToken}` }
    })
  ).json();
  const afterResetDevice = afterResetDevices.devices.find((device) => device.status === 'certified');
  check('reset keeps one certified device', Boolean(afterResetDevice));
  check(
    'reset changes this device message fingerprint',
    afterResetDevice.messageFingerprint !== beforeResetDevice.messageFingerprint
  );
  check(
    'reset changes this device signing fingerprint',
    afterResetDevice.signFingerprint !== beforeResetDevice.signFingerprint
  );

  step = 'a pending device gate can reset the identity';
  const gateName = `gatereset${suffix}`;
  const gateSignup = await fetch(`${BASE}/api/auth/signup`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username: gateName, password: PASSWORD })
  });
  check('a second account signs up for the gate path', gateSignup.ok, String(gateSignup.status));
  const gateUser = await gateSignup.json();

  const ctxE = await browser.createBrowserContext();
  const pageE = await ctxE.newPage();
  await pageE.setViewport({ width: 1280, height: 900 });
  pageE.on('pageerror', (err) => console.log('[gate-first error]', err.message));
  await login(pageE, gateName);
  await waitFor(pageE, () => pageE.$('.sidebar .wordmark'), 20000, 'gate first device chat');

  const ctxF = await browser.createBrowserContext();
  const pageF = await ctxF.newPage();
  await pageF.setViewport({ width: 1280, height: 900 });
  pageF.on('pageerror', (err) => console.log('[gate-pending error]', err.message));
  await pageF.goto(BASE, { waitUntil: 'domcontentloaded' });
  await waitFor(pageF, () => pageF.$('input[name="username"]'), 10000, 'gate pending login form');
  await login(pageF, gateName);
  const gateCopy = await waitFor(
    pageF,
    async () => {
      const text = await pageF.evaluate(() => document.querySelector('.device-gate')?.innerText || '');
      return text.includes('This device needs approval') ? text : null;
    },
    20000,
    'pending gate for reset'
  );
  check('the pending gate offers sign out and reset', /sign out/i.test(gateCopy) && /reset/i.test(gateCopy), gateCopy);
  await pageF.evaluate(() => {
    [...document.querySelectorAll('.device-gate button')]
      .find((button) => /reset/i.test(button.textContent))
      ?.click();
  });
  await waitFor(pageF, () => pageF.$('#reset-title'), 5000, 'reset dialog from the pending gate');
  await typeSafely(pageF, 'input[name="resetPassword"]', PASSWORD);
  await typeSafely(pageF, 'input[name="confirmUsername"]', gateName);
  await pageF.click('.reset-confirm');
  await waitFor(pageF, () => pageF.$('.sidebar .wordmark'), 25000, 'chat after pending gate reset');
  const gateReset = await serverState(gateUser.user.id);
  check('pending gate reset keeps an identity', gateReset.hasIdentity);
  check(
    'pending gate reset certifies the pending browser',
    gateReset.devices.filter((device) => device.status === 'certified').length === 1 && Boolean(await pageF.$('.sidebar .wordmark'))
  );
  await ctxE.close();
  await ctxF.close();
}

async function resetDb() {
  await mongoose.connect(DB_URL, { serverSelectionTimeoutMS: 4000 });
  try {
    await mongoose.connection.dropDatabase();
  } finally {
    await mongoose.disconnect();
  }
}

async function main() {
  // The suite owns 5002; the scan only skips it when an unrelated process got
  // there first. The test database name is fixed so runs are deterministic.
  API_PORT = await pickPort();
  BASE = `http://localhost:${API_PORT}`;
  DB_URL = 'mongodb://127.0.0.1:27017/cipher_browser_multi';
  await resetDb();
  const backend = spawn(process.execPath, ['server.js'], {
    cwd: root,
    env: {
      ...process.env,
      PORT: API_PORT,
      NODE_ENV: 'test',
      MONGODB_URL: DB_URL,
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
    await resetDb().catch(() => {});
    for (const c of checks) console.log(`${c.ok ? 'PASS' : 'FAIL'} ${c.name}`);
  }
}

main().catch((err) => {
  console.error(err.stack || err.message);
  process.exitCode = 1;
});
