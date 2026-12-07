import { canon, sha256Hex } from './canonical.js';
import { signCanonical } from './deviceCrypto.js';

// 16 random bytes, base64 (same shape as the server fixtures).
function nonce() {
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  return btoa(String.fromCharCode(...bytes));
}

// canon("cipher-req-v1", deviceId, METHOD, path, sha256hex(body), ts, nonce).
// The path must be the route without the query string, matching the server's
// req.originalUrl.split('?')[0].
export async function signDeviceRequest({ deviceId, method, path, bodyString = '', signPrivateKey }) {
  const timestamp = Math.floor(Date.now() / 1000);
  const value = nonce();
  const signature = await signCanonical(
    signPrivateKey,
    canon(
      'cipher-req-v1',
      deviceId,
      method.toUpperCase(),
      path,
      await sha256Hex(bodyString),
      String(timestamp),
      value
    )
  );
  return {
    headers: {
      'x-cipher-device': deviceId,
      'x-cipher-timestamp': String(timestamp),
      'x-cipher-nonce': value,
      'x-cipher-signature': signature
    }
  };
}

// canon("cipher-socket-v1", deviceId, sha256hex(token), String(ts), nonce).
export async function signSocketHandshake({ deviceId, token, signPrivateKey }) {
  const timestamp = Math.floor(Date.now() / 1000);
  const value = nonce();
  const signature = await signCanonical(
    signPrivateKey,
    canon('cipher-socket-v1', deviceId, await sha256Hex(token), String(timestamp), value)
  );
  return { deviceId, timestamp, nonce: value, signature };
}
