import config from '../config/index.js';
import { PushSubscription } from '../models/PushSubscription.js';

const MAX_ENDPOINT = 2048;
const MAX_P256DH = 256;
const MAX_AUTH = 128;

function validEndpoint(value) {
  if (typeof value !== 'string') return '';
  const endpoint = value.trim();
  if (endpoint.length === 0 || endpoint.length > MAX_ENDPOINT) return '';
  let url;
  try {
    url = new URL(endpoint);
  } catch {
    return '';
  }
  if (url.protocol !== 'https:') return '';
  if (url.username || url.password) return '';
  return endpoint;
}

function validKey(value, max) {
  if (typeof value !== 'string') return '';
  const key = value.trim();
  return key.length > 0 && key.length <= max ? key : '';
}

export function getPublicKey(_req, res) {
  const enabled = Boolean(config.pushEnabled && config.vapidPublicKey);
  res.json({ enabled, publicKey: enabled ? config.vapidPublicKey : null });
}

export async function subscribe(req, res) {
  const endpoint = validEndpoint(req.body?.endpoint);
  if (!endpoint) return res.status(400).json({ error: 'endpoint must be an https URL' });

  const p256dh = validKey(req.body?.keys?.p256dh, MAX_P256DH);
  const auth = validKey(req.body?.keys?.auth, MAX_AUTH);
  if (!p256dh || !auth) {
    return res.status(400).json({ error: 'keys.p256dh and keys.auth are required strings' });
  }

  const owner = { userId: req.userId, endpoint };
  // Identity accounts subscribe through a certified-device-signed request, so
  // the row is scoped to that device and revocation can delete it. Legacy
  // pre-identity rows keep no deviceId.
  const update = { keys: { p256dh, auth } };
  if (req.device?.deviceId) update.deviceId = req.device.deviceId;

  try {
    await PushSubscription.findOneAndUpdate(
      owner,
      { $set: update },
      { upsert: true, setDefaultsOnInsert: true }
    );
  } catch (err) {
    // A concurrent upsert can win the compound index first; retry without
    // upsert so this user's endpoint row still gets the latest keys.
    if (err?.code !== 11000) throw err;
    await PushSubscription.updateOne(owner, { $set: update });
  }

  res.status(201).json({ ok: true });
}

export async function unsubscribe(req, res) {
  const endpoint = validEndpoint(req.body?.endpoint);
  if (!endpoint) return res.status(400).json({ error: 'endpoint must be an https URL' });

  await PushSubscription.deleteOne({ endpoint, userId: req.userId });
  res.json({ ok: true });
}
