const DB_NAME = 'cipher-keys';
const DB_VERSION = 2;
const STORE = 'keys';
const PREFIX = 'keyPair';
const DEVICE_PREFIX = 'device';

function openDb() {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB_NAME, DB_VERSION);
    req.onupgradeneeded = () => {
      if (!req.result.objectStoreNames.contains(STORE)) {
        req.result.createObjectStore(STORE);
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

// Lazy so importing this module under `node --test` does not touch IndexedDB.
let dbPromise = null;
function db() {
  return (dbPromise ||= openDb());
}

function tx(mode, fn) {
  return db().then(
    (handle) =>
      new Promise((resolve, reject) => {
        const t = handle.transaction(STORE, mode);
        const store = t.objectStore(STORE);
        const req = fn(store);
        t.oncomplete = () => resolve(req.result);
        t.onerror = () => reject(t.error);
      })
  );
}

export async function getUserKey(userId) {
  const slot = `${PREFIX}:${userId}`;
  return tx('readonly', (s) => s.get(slot));
}

export async function setUserKey(userId, keys) {
  const slot = `${PREFIX}:${userId}`;
  await tx('readwrite', (s) => s.put(keys, slot));
}

export async function deleteUserKey(userId) {
  const slot = `${PREFIX}:${userId}`;
  await tx('readwrite', (s) => s.delete(slot));
}

export async function hasUserKey(userId) {
  const existing = await getUserKey(userId);
  return Boolean(existing);
}

// A legacy browser only has the RSA pair. Keep it as the message keys and
// leave the new slots empty; AuthContext fills them before the first request.
export function migrateLegacyKeys(old) {
  return {
    deviceId: null,
    status: null,
    messageKeys: old,
    signKeys: null,
    identityKeys: null,
    deviceList: null,
    certifiedEpoch: null,
    deviceCertificate: null
  };
}

export async function getDeviceState(userId) {
  const slot = `${DEVICE_PREFIX}:${userId}`;
  return tx('readonly', (s) => s.get(slot));
}

export async function setDeviceState(userId, state) {
  const slot = `${DEVICE_PREFIX}:${userId}`;
  await tx('readwrite', (s) => s.put(state, slot));
}

export async function deleteDeviceState(userId) {
  const slot = `${DEVICE_PREFIX}:${userId}`;
  await tx('readwrite', (s) => s.delete(slot));
}
