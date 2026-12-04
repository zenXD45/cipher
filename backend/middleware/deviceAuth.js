import { Device } from '../models/Device.js';
import { canon, sha256Hex } from '../utils/canonical.js';
import { verifyEcdsa } from '../utils/deviceCrypto.js';

const CLOCK_SKEW_S = 300;

// A device-scoped write must be signed by the calling device (D16). The signed
// string covers the deviceId, method, path (no query), the raw-body hash, a
// ±300 s timestamp and a nonce. The JWT proves who you are; the signature
// proves which of your devices you are. Nonces are not stored: operations are
// single-use or idempotent.
export function requireDeviceSignature({ allow = ['certified'], mustMatchParam = null } = {}) {
  return async (req, res, next) => {
    const deviceId = req.get('X-Cipher-Device');
    const timestamp = req.get('X-Cipher-Timestamp');
    const nonce = req.get('X-Cipher-Nonce');
    const signature = req.get('X-Cipher-Signature');
    if (!deviceId || !timestamp || !nonce || !signature) {
      return res.status(401).json({ error: 'Device signature required' });
    }

    const ts = Number(timestamp);
    if (!Number.isInteger(ts) || Math.abs(Date.now() / 1000 - ts) > CLOCK_SKEW_S) {
      return res.status(401).json({ error: 'Device signature expired' });
    }

    if (mustMatchParam && req.params[mustMatchParam] !== deviceId) {
      return res.status(403).json({ error: 'A device may only act for itself' });
    }

    let device;
    try {
      device = await Device.findOne({ deviceId, userId: req.userId }).lean();
    } catch {
      return res.status(401).json({ error: 'Session invalid' });
    }
    if (!device) return res.status(403).json({ error: 'Unknown device' });
    if (!allow.includes(device.status)) {
      return res.status(403).json({ error: 'Device is not authorized' });
    }

    const path = req.originalUrl.split('?')[0];
    const canonical = canon(
      'cipher-req-v1',
      deviceId,
      req.method,
      path,
      sha256Hex(req.rawBody ?? ''),
      timestamp,
      nonce
    );
    if (!verifyEcdsa(device.signSpki, canonical, signature)) {
      return res.status(403).json({ error: 'Invalid device signature' });
    }

    req.device = device;
    next();
  };
}

// Pre-identity accounts keep the legacy JWT-only handshake; once identity
// exists, device-scoped reads need a certified device signature (D26/D27).
export function requireDeviceSignatureIfIdentity() {
  return (req, res, next) => {
    if (!req.user.identity) return next();
    return requireDeviceSignature({ allow: ['certified'] })(req, res, next);
  };
}
