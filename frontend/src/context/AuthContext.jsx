import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from 'react';
import { io } from 'socket.io-client';
import { api, getToken, setToken } from '../lib/api.js';
import { API_BASE } from '../lib/config.js';
import * as keyStore from '../lib/keyStore.js';
import { canon } from '../lib/canonical.js';
import { fingerprint, fromB64, importPrivateKey } from '../lib/crypto.js';
import {
  buildDeviceCert,
  buildDeviceList,
  buildRoleCert,
  deviceFingerprint,
  generateDeviceKeys,
  generateIdentityKeys,
  verifyCanonical,
  verifyDeviceList
} from '../lib/deviceCrypto.js';
import {
  createEcdhPair,
  assertPairingTargetBinding,
  decryptIdentityBundle,
  deriveEcdhSecret,
  encryptIdentityBundle,
  pairingCode,
  signKeyAck
} from '../lib/pairing.js';
import { decideListUpdate, listStatementHash } from '../lib/peerTrust.js';
import { signSocketHandshake } from '../lib/requestSigning.js';

const AuthContext = createContext(null);

const BOOTSTRAP_TOKEN_KEY = 'cipher:bootstrapToken';
const BOOTSTRAP_TOKEN_TTL_MS = 10 * 60 * 1000;

function blankState() {
  return {
    deviceId: null,
    status: null,
    messageKeys: null,
    signKeys: null,
    identityKeys: null,
    deviceList: null,
    certifiedEpoch: null,
    deviceCertificate: null
  };
}

function deviceName() {
  if (typeof navigator === 'undefined') return 'This device';
  return navigator.userAgentData?.platform || navigator.platform || 'This device';
}

function rememberBootstrapToken(userId, token) {
  try {
    sessionStorage.setItem(
      `${BOOTSTRAP_TOKEN_KEY}:${userId}`,
      JSON.stringify({ token, expiresAt: Date.now() + BOOTSTRAP_TOKEN_TTL_MS })
    );
  } catch {
    /* storage unavailable; the token stays in memory for this attempt */
  }
}

function savedBootstrapToken(userId) {
  try {
    const raw = sessionStorage.getItem(`${BOOTSTRAP_TOKEN_KEY}:${userId}`);
    if (!raw) return null;
    const saved = JSON.parse(raw);
    if (!saved?.token || saved.expiresAt < Date.now()) {
      sessionStorage.removeItem(`${BOOTSTRAP_TOKEN_KEY}:${userId}`);
      return null;
    }
    return saved.token;
  } catch {
    return null;
  }
}

function forgetBootstrapToken(userId) {
  try {
    sessionStorage.removeItem(`${BOOTSTRAP_TOKEN_KEY}:${userId}`);
  } catch {
    /* nothing to clear */
  }
}

function toBase64Url(bytes) {
  let bin = '';
  for (const byte of bytes) bin += String.fromCharCode(byte);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

async function answerChallenge(ciphertext, privateKeyB64) {
  const privateKey = await importPrivateKey(privateKeyB64);
  const plain = await crypto.subtle.decrypt({ name: 'RSA-OAEP' }, privateKey, fromB64(ciphertext));
  return toBase64Url(new Uint8Array(plain));
}

async function buildIdentityPayload(userId, keys) {
  return {
    masterSpki: keys.master.publicKey,
    masterFingerprint: await fingerprint(keys.master.publicKey),
    selfSigningSpki: keys.selfSigning.publicKey,
    selfSigningFingerprint: await fingerprint(keys.selfSigning.publicKey),
    selfSigningCert: await buildRoleCert(
      'self-signing',
      keys.selfSigning.publicKey,
      keys.master.privateKey,
      userId
    ),
    userSigningSpki: keys.userSigning.publicKey,
    userSigningFingerprint: await fingerprint(keys.userSigning.publicKey),
    userSigningCert: await buildRoleCert(
      'user-signing',
      keys.userSigning.publicKey,
      keys.master.privateKey,
      userId
    )
  };
}

// The stored identity must carry exactly the local public keys, and its role
// certs must chain to the local master key. Certificates are randomised, so
// they are verified rather than compared byte-for-byte.
async function assertStoredIdentity(userId, keys, stored) {
  if (!stored) throw new Error('The server has no identity for this account');

  const expected = {
    masterSpki: keys.master.publicKey,
    masterFingerprint: await fingerprint(keys.master.publicKey),
    selfSigningSpki: keys.selfSigning.publicKey,
    selfSigningFingerprint: await fingerprint(keys.selfSigning.publicKey),
    userSigningSpki: keys.userSigning.publicKey,
    userSigningFingerprint: await fingerprint(keys.userSigning.publicKey)
  };
  for (const field of Object.keys(expected)) {
    if (expected[field] !== stored[field]) {
      throw new Error('The server identity does not match this device');
    }
  }

  const selfOk = await verifyCanonical(
    keys.master.publicKey,
    canon('cipher-role-v1', userId, 'self-signing', stored.selfSigningSpki),
    stored.selfSigningCert
  );
  const userOk = await verifyCanonical(
    keys.master.publicKey,
    canon('cipher-role-v1', userId, 'user-signing', stored.userSigningSpki),
    stored.userSigningCert
  );
  if (!selfOk || !userOk) throw new Error('The server identity certificates do not verify');
}

// A certified device that lost the identity bundle still holds only its own
// device keys. Accept the server's public identity only after its fingerprints
// and both role certificates chain from the MSK it names.
async function verifyPublicIdentity(userId, stored) {
  if (!stored?.masterSpki || !stored?.selfSigningSpki || !stored?.userSigningSpki) {
    throw new Error('The server has no identity for this account');
  }
  if (
    (await fingerprint(stored.masterSpki)) !== stored.masterFingerprint ||
    (await fingerprint(stored.selfSigningSpki)) !== stored.selfSigningFingerprint ||
    (await fingerprint(stored.userSigningSpki)) !== stored.userSigningFingerprint
  ) {
    throw new Error('The server identity does not match this account');
  }
  const selfOk = await verifyCanonical(
    stored.masterSpki,
    canon('cipher-role-v1', userId, 'self-signing', stored.selfSigningSpki),
    stored.selfSigningCert
  );
  const userOk = await verifyCanonical(
    stored.masterSpki,
    canon('cipher-role-v1', userId, 'user-signing', stored.userSigningSpki),
    stored.userSigningCert
  );
  if (!selfOk || !userOk) throw new Error('The server identity certificates do not verify');
  return {
    master: { publicKey: stored.masterSpki },
    selfSigning: { publicKey: stored.selfSigningSpki },
    userSigning: { publicKey: stored.userSigningSpki },
    selfSigningCert: stored.selfSigningCert,
    userSigningCert: stored.userSigningCert,
    masterFingerprint: stored.masterFingerprint
  };
}

function withSettings(storedUser) {
  return {
    ...storedUser,
    settings: {
      readReceipts: storedUser.settings?.readReceipts !== false,
      typingIndicators: storedUser.settings?.typingIndicators !== false
    }
  };
}

function deviceCredentials(state) {
  return { deviceId: state.deviceId, signPrivateKey: state.signKeys.privateKey };
}

// Read the subject without trusting the token: a revoked session is already
// rejected by the server, and this only picks which local device slot to show.
function tokenSubject(token) {
  try {
    const part = token.split('.')[1].replace(/-/g, '+').replace(/_/g, '/');
    const payload = JSON.parse(atob(part));
    return typeof payload.sub === 'string' ? payload.sub : null;
  } catch {
    return null;
  }
}

// Device-list rows are rebuilt explicitly so an unexpected field cannot ride
// into the MSK-signed statement from the previous one.
function listRow(device) {
  return {
    deviceId: device.deviceId,
    messageFingerprint: device.messageFingerprint,
    signFingerprint: device.signFingerprint,
    status: device.status,
    certifiedEpoch: device.certifiedEpoch
  };
}

export function AuthProvider({ children }) {
  const [user, setUser] = useState(null);
  const [ready, setReady] = useState(false);
  const [ownKeys, setOwnKeys] = useState(null);
  const [deviceState, setDeviceStateValue] = useState(null);
  const [authEpoch, setAuthEpoch] = useState(0);
  const [authError, setAuthError] = useState(null);
  const [bootstrapError, setBootstrapError] = useState(null);
  const [pairingDelivered, setPairingDelivered] = useState(null);
  const [pairingError, setPairingError] = useState(null);
  const [pairingSignal, setPairingSignal] = useState(null);

  // Read by socket/async handlers that outlive a render. Ephemeral ECDH
  // private keys live only in this ref; nothing here is persisted or logged.
  const deviceStateRef = useRef(null);
  const userRef = useRef(null);
  const pairingSessions = useRef(new Map());
  const pairingSocket = useRef(null);
  const pairingHandlers = useRef({});
  deviceStateRef.current = deviceState;
  userRef.current = user;

  const bootstrap = useCallback(async (storedUser, issuedBootstrapToken = null) => {
    const userId = storedUser.id;
    setBootstrapError(null);
    if (issuedBootstrapToken) rememberBootstrapToken(userId, issuedBootstrapToken);

    // 1. Load the v2 slot, or migrate the pre-device RSA pair.
    let state = await keyStore.getDeviceState(userId);
    if (!state) {
      const legacy = await keyStore.getUserKey(userId);
      state = legacy ? keyStore.migrateLegacyKeys(legacy) : blankState();
    }

    // 2. Ensure device keys (reusing the legacy RSA key). Identity keys are
    // generated only on the first-run bootstrap path: a pending device never
    // invents an identity, so one certified without the bundle stays honest
    // about not holding it.
    if (!state.messageKeys?.privateKey || !state.signKeys?.privateKey) {
      const generated = await generateDeviceKeys();
      if (!state.messageKeys?.privateKey) state.messageKeys = generated.messageKeys;
      if (!state.signKeys?.privateKey) state.signKeys = generated.signKeys;
    }

    // Persist before the first request so a lost response cannot lose keys.
    await keyStore.setDeviceState(userId, state);
    setOwnKeys(state.messageKeys);
    setDeviceStateValue(state);

    // 3. Register (idempotent for this key pair) and learn the server status.
    let device;
    try {
      ({ device } = await api.registerDevice({
        name: deviceName(),
        messageSpki: state.messageKeys.publicKey,
        signSpki: state.signKeys.publicKey
      }));
    } catch (err) {
      if (err.status === 409) {
        state = { ...state, status: 'revoked' };
        await keyStore.setDeviceState(userId, state);
        setDeviceStateValue(state);
        return state;
      }
      throw err;
    }

    state = {
      ...state,
      deviceId: device.deviceId,
      status: device.status,
      deviceCertificate: device.certificate ?? state.deviceCertificate ?? null
    };
    await keyStore.setDeviceState(userId, state);
    setDeviceStateValue(state);

    const { user: profile } = await api.getUser(userId);

    // A certified browser either holds the identity root it claims, or (bundle
    // lost) verifies the public identity and its stored device certificate.
    if (device.status === 'certified') {
      const storedList = profile.deviceList ?? state.deviceList;
      if (state.identityKeys?.master?.publicKey) {
        await assertStoredIdentity(userId, state.identityKeys, profile.identity);
        if (
          storedList &&
          !(await verifyDeviceList(storedList.statement, storedList.signature, state.identityKeys.master.publicKey))
        ) {
          throw new Error('The server device list does not verify');
        }
      } else {
        if (!storedList?.statement) throw new Error('This account has no signed device list');
        const identityPublic = await verifyPublicIdentity(userId, profile.identity);
        if (!(await verifyDeviceList(storedList.statement, storedList.signature, identityPublic.master.publicKey))) {
          throw new Error('The server device list does not verify');
        }
        const mine = storedList.statement.devices.find((d) => d.deviceId === state.deviceId);
        if (
          !mine ||
          mine.status !== 'certified' ||
          mine.messageFingerprint !== (await fingerprint(state.messageKeys.publicKey)) ||
          mine.signFingerprint !== (await fingerprint(state.signKeys.publicKey))
        ) {
          throw new Error('The signed device list does not include this device');
        }
        if (
          !state.deviceCertificate ||
          !(await verifyCanonical(
            identityPublic.selfSigning.publicKey,
            canon('cipher-device-v1', userId, state.deviceId, state.messageKeys.publicKey, state.signKeys.publicKey),
            state.deviceCertificate
          ))
        ) {
          throw new Error('The device certificate does not verify');
        }
        state = { ...state, identityKeys: null, identityPublic };
      }
      forgetBootstrapToken(userId);
      state = {
        ...state,
        deviceList: storedList ?? null,
        certifiedEpoch: storedList?.epoch ?? state.certifiedEpoch
      };
      await keyStore.setDeviceState(userId, state);
      setDeviceStateValue(state);
      return state;
    }

    // An account that already has identity gets a pending device; approval is
    // the pairing flow, not a second bootstrap.
    if (profile.identity) return state;

    // 4. First run: answer the legacy-key challenge, or use the login token.
    const token = issuedBootstrapToken || savedBootstrapToken(userId);
    let proof = null;
    if (profile.publicKey) {
      const { challengeId, ciphertext } = await api.identityChallenge();
      let challenge;
      try {
        challenge = await answerChallenge(ciphertext, state.messageKeys.privateKey);
      } catch {
        forgetBootstrapToken(userId);
        const error = new Error(
          'This browser does not hold the key this account was created with. Reset your identity to continue.'
        );
        error.code = 'lost-key';
        setBootstrapError('lost-key');
        throw error;
      }
      proof = { challengeId, challenge };
    } else if (token) {
      proof = { bootstrapToken: token };
    } else {
      throw new Error('Sign in again to finish setting up this account');
    }

    if (!state.identityKeys?.master?.privateKey) {
      state.identityKeys = await generateIdentityKeys();
    }
    const identity = await buildIdentityPayload(userId, state.identityKeys);
    const certificate = await buildDeviceCert(
      {
        userId,
        deviceId: state.deviceId,
        messageSpki: state.messageKeys.publicKey,
        signSpki: state.signKeys.publicKey
      },
      state.identityKeys.selfSigning.privateKey
    );
    const devicePayload = {
      deviceId: state.deviceId,
      name: deviceName(),
      messageSpki: state.messageKeys.publicKey,
      signSpki: state.signKeys.publicKey,
      certificate
    };
    const { statement, signature } = await buildDeviceList(
      {
        userId,
        epoch: 1,
        masterFingerprint: identity.masterFingerprint,
        devices: [
          {
            deviceId: state.deviceId,
            messageFingerprint: await fingerprint(state.messageKeys.publicKey),
            signFingerprint: await fingerprint(state.signKeys.publicKey),
            status: 'certified',
            certifiedEpoch: 1
          }
        ]
      },
      state.identityKeys.master.privateKey
    );

    // Persist the list before the bootstrap request for the same reason.
    state = { ...state, deviceList: { statement, signature, epoch: 1 }, certifiedEpoch: 1 };
    await keyStore.setDeviceState(userId, state);
    setDeviceStateValue(state);

    let result;
    try {
      result = await api.bootstrapIdentity({
        ...proof,
        identity,
        device: devicePayload,
        deviceList: statement,
        statementSignature: signature
      });
    } catch (err) {
      if (proof.bootstrapToken && err.status === 400) forgetBootstrapToken(userId);
      throw err;
    }

    // 5. The server must store exactly the identity this device generated.
    await assertStoredIdentity(userId, state.identityKeys, result.identity);
    if (result.device?.deviceId !== state.deviceId) {
      throw new Error('The server registered a different device');
    }
    const list = result.deviceList ?? { statement, signature, epoch: 1 };
    if (!(await verifyDeviceList(list.statement, list.signature, state.identityKeys.master.publicKey))) {
      throw new Error('The server device list does not verify');
    }

    forgetBootstrapToken(userId);
    state = {
      ...state,
      status: result.device?.status === 'certified' ? 'certified' : 'pending',
      deviceList: list,
      certifiedEpoch: list.epoch,
      deviceCertificate: result.device?.certificate ?? state.deviceCertificate ?? null
    };
    await keyStore.setDeviceState(userId, state);
    setDeviceStateValue(state);
    return state;
  }, []);

  useEffect(() => {
    let cancelled = false;
    async function restore() {
      const token = getToken();
      if (!token) {
        setReady(true);
        return;
      }
      try {
        const { user: storedUser } = await api.me();
        if (cancelled) return;
        try {
          await bootstrap(storedUser);
        } catch (err) {
          // A browser without the legacy key stays signed in only to reach the
          // reset screen; it never gets the chat.
          if (err.code !== 'lost-key') throw err;
        }
        if (cancelled) return;
        setUser(withSettings(storedUser));
      } catch {
        const sub = tokenSubject(token);
        let revoked = null;
        if (sub) {
          try {
            const state = await keyStore.getDeviceState(sub);
            if (state?.status === 'revoked') revoked = state;
          } catch {
            /* storage unavailable; fall back to signed out */
          }
        }
        if (!cancelled) {
          if (revoked) setDeviceStateValue(revoked);
          else setToken(null);
        }
      }
      if (!cancelled) setReady(true);
    }
    restore();
    const onUnauth = () => {
      setToken(null);
      setUser(null);
      setOwnKeys(null);
      setDeviceStateValue(null);
      setBootstrapError(null);
      pairingSocket.current?.disconnect();
      pairingSocket.current = null;
      pairingSessions.current.clear();
      setReady(true);
    };
    window.addEventListener('cipher:unauthorized', onUnauth);
    return () => {
      cancelled = true;
      window.removeEventListener('cipher:unauthorized', onUnauth);
    };
  }, [bootstrap]);

  const signup = useCallback(
    async (fields) => {
      setAuthError(null);
      const data = await api.signup(fields);
      setToken(data.token);
      await bootstrap(data.user, data.bootstrapToken);
      setUser(withSettings(data.user));
      setReady(true);
    },
    [bootstrap]
  );

  const login = useCallback(
    async (fields) => {
      setAuthError(null);
      const data = await api.login(fields);
      setToken(data.token);
      try {
        await bootstrap(data.user, data.bootstrapToken);
      } catch (err) {
        if (err.code !== 'lost-key') throw err;
      }
      setUser(withSettings(data.user));
      setReady(true);
    },
    [bootstrap]
  );

  const closePairing = useCallback(() => {
    pairingSocket.current?.disconnect();
    pairingSocket.current = null;
    pairingSessions.current.clear();
    setPairingDelivered(null);
    setPairingError(null);
    setPairingSignal(null);
  }, []);

  const logout = useCallback(() => {
    if (user?.id) forgetBootstrapToken(user.id);
    api.logout().catch(() => {});
    closePairing();
    setToken(null);
    setUser(null);
    setOwnKeys(null);
    setDeviceStateValue(null);
    setBootstrapError(null);
  }, [user, closePairing]);

  const updateSelf = useCallback((patch) => {
    setUser((u) => (u ? { ...u, ...patch } : u));
  }, []);

  // Own profile + signed list, verified with the identity root it names. Pairing
  // starts from this trust anchor; nothing the server sends is used unverified.
  const profileFor = useCallback(async () => {
    const id = userRef.current?.id;
    if (!id) throw new Error('You are signed out');
    const { user: profile } = await api.getUser(id);
    if (!profile?.identity?.masterSpki) throw new Error('This account has no identity yet');
    if (!profile.deviceList) throw new Error('This account has no signed device list');
    const ok = await verifyDeviceList(
      profile.deviceList.statement,
      profile.deviceList.signature,
      profile.identity.masterSpki
    );
    if (!ok) throw new Error('The device list signature does not verify');
    return profile;
  }, []);

  const receiveIdentityBundle = useCallback(
    async (payload) => {
      const state = deviceStateRef.current;
      const currentUser = userRef.current;
      if (!state?.deviceId || !currentUser?.id || state.status !== 'pending') return;
      const { pairId, fromDeviceId, toDeviceId, bundle, signature } = payload || {};
      if (toDeviceId !== state.deviceId || !bundle?.iv || !bundle?.ciphertext) return;

      const session = pairingSessions.current.get(pairId);
      if (!session || session.role !== 'new' || session.newDeviceId !== state.deviceId) return;
      if (fromDeviceId !== session.approverDeviceId) return;

      try {
        const profile = await profileFor();
        const list = profile.deviceList;
        const approver = list.statement.devices.find((d) => d.deviceId === fromDeviceId);
        if (!approver || approver.status !== 'certified') {
          throw new Error('The approving device is not certified');
        }
        // The code bound this exact approver key; a key swap must abort here.
        if (approver.signFingerprint !== session.approverSignFingerprint) {
          throw new Error('The approving device key changed');
        }

        const decrypted = await decryptIdentityBundle(
          {
            secret: session.secret,
            pairId,
            newDeviceId: state.deviceId,
            approverDeviceId: fromDeviceId,
            masterFingerprint: profile.identity.masterFingerprint,
            epoch: list.epoch,
            iv: bundle.iv,
            ciphertext: bundle.ciphertext,
            signature
          },
          session.approverSignSpki
        );

        // The bundle identity is authoritative; a server profile that disagrees
        // with it aborts the transfer instead of overwriting trust.
        if (decrypted.identityFingerprint !== profile.identity.masterFingerprint) {
          throw new Error('The identity bundle does not match this account');
        }
        if ((await fingerprint(decrypted.identity.master.publicKey)) !== decrypted.identityFingerprint) {
          throw new Error('The identity bundle is inconsistent');
        }
        const selfOk = await verifyCanonical(
          decrypted.identity.master.publicKey,
          canon('cipher-role-v1', currentUser.id, 'self-signing', decrypted.identity.selfSigning.publicKey),
          decrypted.identityCertificates.selfSigningCert
        );
        const userOk = await verifyCanonical(
          decrypted.identity.master.publicKey,
          canon('cipher-role-v1', currentUser.id, 'user-signing', decrypted.identity.userSigning.publicKey),
          decrypted.identityCertificates.userSigningCert
        );
        if (!selfOk || !userOk) throw new Error('The identity certificates do not verify');

        if (
          !(await verifyDeviceList(
            decrypted.deviceList.statement,
            decrypted.deviceList.signature,
            decrypted.identity.master.publicKey
          ))
        ) {
          throw new Error('The signed device list does not verify');
        }
        const mine = decrypted.deviceList.statement.devices.find((d) => d.deviceId === state.deviceId);
        if (
          !mine ||
          mine.status !== 'certified' ||
          mine.messageFingerprint !== (await fingerprint(state.messageKeys.publicKey)) ||
          mine.signFingerprint !== (await fingerprint(state.signKeys.publicKey))
        ) {
          throw new Error('The signed device list does not include this device');
        }
        if (
          !(await verifyCanonical(
            decrypted.identity.selfSigning.publicKey,
            canon(
              'cipher-device-v1',
              currentUser.id,
              state.deviceId,
              state.messageKeys.publicKey,
              state.signKeys.publicKey
            ),
            decrypted.deviceCertificate
          ))
        ) {
          throw new Error('The device certificate does not verify');
        }

        const next = {
          ...state,
          status: 'certified',
          identityKeys: decrypted.identity,
          identityCertificates: decrypted.identityCertificates,
          deviceCertificate: decrypted.deviceCertificate,
          deviceList: decrypted.deviceList,
          certifiedEpoch: decrypted.deviceList.epoch
        };
        await keyStore.setDeviceState(currentUser.id, next);
        setDeviceStateValue(next);
        setPairingError(null);

        const ack = await signKeyAck(pairId, state.deviceId, state.signKeys.privateKey);
        const socket = pairingSocket.current;
        socket?.emit('device:keys-ack', { pairId, signature: ack });
        pairingSessions.current.delete(pairId);
        // Let the ack flush before closing the relay socket.
        setTimeout(() => {
          socket?.disconnect();
          if (pairingSocket.current === socket) pairingSocket.current = null;
        }, 1000);
        setPairingDelivered({ pairId, at: Date.now() });
      } catch (err) {
        // Never echo key material or a distinguishing failure reason.
        setPairingError(err.message || 'Could not verify the identity keys');
      }
    },
    [profileFor]
  );

  const receiveKeyAck = useCallback((payload) => {
    const state = deviceStateRef.current;
    if (!state?.deviceId) return;
    if (payload?.toDeviceId && payload.toDeviceId !== state.deviceId) return;
    // The bundle is delivered and the pairing is over; drop the approver's
    // ephemeral key and derived secret.
    if (payload?.pairId) pairingSessions.current.delete(payload.pairId);
    setPairingDelivered({ pairId: payload?.pairId, at: Date.now() });
  }, []);

  const receivePairSignal = useCallback((kind, payload) => {
    if (!payload?.pairId) return;
    setPairingSignal({ kind, pairId: payload.pairId, at: Date.now() });
  }, []);

  pairingHandlers.current = {
    receive: receiveIdentityBundle,
    ack: receiveKeyAck,
    signal: receivePairSignal
  };

  // The key relay is a second, short-lived socket for the pairing session only;
  // it carries no application traffic and is closed with the flow.
  const ensurePairingSocket = useCallback(
    () =>
      new Promise((resolve, reject) => {
        const existing = pairingSocket.current;
        if (existing) {
          if (existing.connected) return resolve(existing);
          existing.once('connect', () => resolve(existing));
          existing.once('connect_error', () => reject(new Error('Could not reach the key relay')));
          return;
        }

        const socket = io(API_BASE || window.location.origin, {
          auth: (callback) => {
            const token = getToken();
            const state = deviceStateRef.current;
            if (!token) return callback({});
            if (state?.deviceId && state?.signKeys?.privateKey) {
              signSocketHandshake({
                deviceId: state.deviceId,
                token,
                signPrivateKey: state.signKeys.privateKey
              })
                .then((handshake) => callback({ token, ...handshake }))
                .catch(() => callback({ token }));
              return;
            }
            callback({ token });
          },
          transports: ['websocket']
        });
        pairingSocket.current = socket;
        socket.on('device:keys', (payload) => pairingHandlers.current.receive?.(payload));
        socket.on('device:keys-ack', (payload) => pairingHandlers.current.ack?.(payload));
        socket.on('device:pair', (payload) => pairingHandlers.current.signal?.('started', payload));
        socket.on('device:pair-joined', (payload) =>
          pairingHandlers.current.signal?.('joined', payload)
        );
        socket.once('connect', () => resolve(socket));
        socket.once('connect_error', () => reject(new Error('Could not reach the key relay')));
      }),
    []
  );

  const startPairing = useCallback(async (newDeviceId) => {
    const state = deviceStateRef.current;
    if (!state?.deviceId || state.status !== 'certified') {
      throw new Error('Only an approved device can add another device');
    }
    if (!state.identityKeys?.master?.privateKey || !state.identityKeys?.selfSigning?.privateKey) {
      throw new Error(
        'This device is missing the account identity keys, so it cannot approve another device. Sign in on a device that has them, or reset the identity.'
      );
    }
    const ephemeral = await createEcdhPair();
    const result = await api.startPairing(
      newDeviceId,
      { approverEphPub: ephemeral.publicKey },
      deviceCredentials(state)
    );
    // A retry replaces the pairing; the old ephemeral key must not linger.
    for (const [key, existing] of pairingSessions.current) {
      if (existing.role === 'approver' && existing.newDeviceId === newDeviceId) {
        pairingSessions.current.delete(key);
      }
    }
    pairingSessions.current.set(result.pairId, {
      role: 'approver',
      pairId: result.pairId,
      newDeviceId,
      privateKey: ephemeral.privateKey,
      nonce: result.nonce
    });
    ensurePairingSocket().catch(() => {});
    return result;
  }, [ensurePairingSocket]);

  const getPairing = useCallback(
    async (newDeviceId) => {
      let pairing;
      try {
        pairing = await api.getPairing(newDeviceId);
      } catch (err) {
        if (err.status === 404) return null;
        throw err;
      }
      const profile = await profileFor();
      const approver = profile.deviceList.statement.devices.find(
        (d) => d.deviceId === pairing.approverDeviceId
      );
      if (!approver || approver.status !== 'certified') {
        throw new Error('The approving device is not in the signed device list');
      }
      // The signed list pins fingerprints, not SPKIs; take the SPKIs from the
      // owner's device rows only when they match the signed fingerprints.
      const { devices } = await api.devices();
      const approverRow = devices.find((d) => d.deviceId === pairing.approverDeviceId);
      if (
        !approverRow ||
        approverRow.messageFingerprint !== approver.messageFingerprint ||
        approverRow.signFingerprint !== approver.signFingerprint
      ) {
        throw new Error('The approving device keys do not match the signed list');
      }
      return {
        ...pairing,
        approver: { ...approver, messageSpki: approverRow.messageSpki, signSpki: approverRow.signSpki }
      };
    },
    [profileFor]
  );

  const joinPairing = useCallback(
    async (newDeviceId) => {
      const state = deviceStateRef.current;
      if (!state?.deviceId || state.deviceId !== newDeviceId) {
        throw new Error('Only this pending device can join its pairing');
      }
      const pairing = await getPairing(newDeviceId);
      if (!pairing) throw new Error('No pairing request yet');

      const ephemeral = await createEcdhPair();
      await api.joinPairing(
        newDeviceId,
        { pairId: pairing.pairId, newDeviceEphPub: ephemeral.publicKey },
        deviceCredentials(state)
      );
      const secret = await deriveEcdhSecret(ephemeral.privateKey, pairing.approverEphPub);
      const approverFp = await deviceFingerprint(pairing.approver.messageSpki, pairing.approver.signSpki);
      const newFp = await deviceFingerprint(state.messageKeys.publicKey, state.signKeys.publicKey);
      const code = await pairingCode(secret, approverFp, newFp, pairing.nonce, pairing.pairId);

      pairingSessions.current.set(pairing.pairId, {
        role: 'new',
        pairId: pairing.pairId,
        newDeviceId,
        privateKey: ephemeral.privateKey,
        secret,
        nonce: pairing.nonce,
        approverDeviceId: pairing.approverDeviceId,
        approverSignSpki: pairing.approver.signSpki,
        approverSignFingerprint: pairing.approver.signFingerprint,
        code
      });
      ensurePairingSocket().catch(() => {});
      return {
        pairId: pairing.pairId,
        code,
        approverDeviceId: pairing.approverDeviceId,
        expiresAt: pairing.expiresAt
      };
    },
    [ensurePairingSocket, getPairing]
  );

  // Approver side: derive (or re-derive) the code from the joined ephemeral
  // key. A re-join with a new key changes the code; the caller clears its entry.
  const getApproverCode = useCallback(async (newDeviceId) => {
    let pairing;
    try {
      pairing = await api.getPairing(newDeviceId);
    } catch (err) {
      if (err.status === 404 || err.status === 409) {
        for (const [key, existing] of pairingSessions.current) {
          if (existing.role === 'approver' && existing.newDeviceId === newDeviceId) {
            pairingSessions.current.delete(key);
          }
        }
        return { stale: true };
      }
      throw err;
    }
    const session = pairingSessions.current.get(pairing.pairId);
    if (!session || session.role !== 'approver') return { stale: true };
    if (!pairing.newDeviceEphPub) return { joined: false };

    const changed = session.newDeviceEphPub !== pairing.newDeviceEphPub;
    if (changed) {
      const state = deviceStateRef.current;
      const { devices } = await api.devices();
      const target = devices.find((d) => d.deviceId === newDeviceId);
      if (!target) throw new Error('The new device is no longer waiting');
      session.newDeviceEphPub = pairing.newDeviceEphPub;
      session.secret = await deriveEcdhSecret(session.privateKey, pairing.newDeviceEphPub);
      session.approverFp = await deviceFingerprint(state.messageKeys.publicKey, state.signKeys.publicKey);
      session.newFp = await deviceFingerprint(target.messageSpki, target.signSpki);
      session.code = await pairingCode(
        session.secret,
        session.approverFp,
        session.newFp,
        pairing.nonce,
        pairing.pairId
      );
      // A code change invalidates anything previously certified for this pair.
      session.certified = undefined;
    }
    return {
      joined: true,
      changed,
      code: session.code,
      pairId: pairing.pairId,
      expiresAt: pairing.expiresAt
    };
  }, []);

  const certifyDevice = useCallback(async ({ newDeviceId, pairId }) => {
    const state = deviceStateRef.current;
    const currentUser = userRef.current;
    if (
      !state?.identityKeys?.master?.privateKey ||
      !state?.identityKeys?.selfSigning?.privateKey ||
      state.status !== 'certified' ||
      !currentUser?.id
    ) {
      throw new Error(
        'This device is missing the account identity keys, so it cannot approve another device. Sign in on a device that has them, or reset the identity.'
      );
    }
    const session = pairingSessions.current.get(pairId);
    if (!session) throw new Error('This pairing has expired; start again');
    if (!state.deviceList) throw new Error('No signed device list to extend');
    if (
      !(await verifyDeviceList(
        state.deviceList.statement,
        state.deviceList.signature,
        state.identityKeys.master.publicKey
      ))
    ) {
      throw new Error('The signed device list does not verify');
    }
    const { devices } = await api.devices();
    const target = devices.find((d) => d.deviceId === newDeviceId);
    if (!target || target.status !== 'pending') throw new Error('That device is no longer waiting');
    // The user approved the code for these exact keys; a server-side key swap
    // after the code was shown must abort before any certificate is built.
    await assertPairingTargetBinding({
      session,
      targetMessageSpki: target.messageSpki,
      targetSignSpki: target.signSpki,
      approverMessageSpki: state.messageKeys.publicKey,
      approverSignSpki: state.signKeys.publicKey
    });

    const previous = state.deviceList.statement;
    const epoch = previous.epoch + 1;
    const certificate = await buildDeviceCert(
      {
        userId: currentUser.id,
        deviceId: newDeviceId,
        messageSpki: target.messageSpki,
        signSpki: target.signSpki
      },
      state.identityKeys.selfSigning.privateKey
    );
    const rows = previous.devices
      .filter((d) => d.deviceId !== newDeviceId)
      .map(listRow);
    rows.push({
      deviceId: newDeviceId,
      messageFingerprint: target.messageFingerprint,
      signFingerprint: target.signFingerprint,
      status: 'certified',
      certifiedEpoch: epoch
    });
    const { statement, signature } = await buildDeviceList(
      {
        userId: currentUser.id,
        epoch,
        masterFingerprint: previous.masterFingerprint,
        devices: rows
      },
      state.identityKeys.master.privateKey
    );
    const result = await api.certifyDevice(
      newDeviceId,
      { pairId, certificate, deviceList: statement, statementSignature: signature },
      deviceCredentials(state)
    );

    const next = {
      ...state,
      deviceList: result.deviceList,
      certifiedEpoch: result.deviceList.epoch
    };
    await keyStore.setDeviceState(currentUser.id, next);
    setDeviceStateValue(next);
    session.certified = {
      certificate,
      device: result.device,
      deviceList: result.deviceList
    };
    return result;
  }, []);

  const sendIdentityBundle = useCallback(
    async ({ newDeviceId, pairId }) => {
      const state = deviceStateRef.current;
      const currentUser = userRef.current;
      if (!state?.identityKeys?.master?.privateKey) {
        throw new Error(
          'This device is missing the account identity keys, so it cannot send the identity bundle. Sign in on a device that has them, or reset the identity.'
        );
      }
      if (!currentUser?.id) throw new Error('You are signed out');
      const session = pairingSessions.current.get(pairId);
      if (!session?.secret) throw new Error('This pairing has expired; start again');
      if (!session.certified) throw new Error('Approve this device before sending the keys');

      const profile = await profileFor();
      const bundle = {
        userId: currentUser.id,
        identityFingerprint: profile.identity.masterFingerprint,
        identity: state.identityKeys,
        identityCertificates: {
          selfSigningCert: profile.identity.selfSigningCert,
          userSigningCert: profile.identity.userSigningCert
        },
        deviceCertificate: session.certified.device?.certificate || session.certified.certificate,
        deviceList: session.certified.deviceList
      };
      const encrypted = await encryptIdentityBundle({
        secret: session.secret,
        pairId,
        newDeviceId,
        approverDeviceId: state.deviceId,
        masterFingerprint: profile.identity.masterFingerprint,
        epoch: session.certified.deviceList.epoch,
        bundle,
        signPrivateKey: state.signKeys.privateKey
      });

      const socket = await ensurePairingSocket();
      socket.emit('device:keys', {
        pairId,
        toDeviceId: newDeviceId,
        bundle: { iv: encrypted.iv, ciphertext: encrypted.ciphertext },
        signature: encrypted.signature
      });
      return { sent: true };
    },
    [ensurePairingSocket, profileFor]
  );

  // Identity reset: fresh identity and fresh device keys (never the old pair),
  // an epoch-1 list for the new device, and the caller's re-auth proof. The
  // response token replaces the one that the reset invalidated.
  const resetIdentity = useCallback(async ({ password, googleCredential } = {}) => {
    const currentUser = userRef.current;
    const previous = deviceStateRef.current;
    if (!currentUser?.id || !previous?.deviceId) throw new Error('You are signed out');

    const identityKeys = await generateIdentityKeys();
    const deviceKeys = await generateDeviceKeys();
    const identity = await buildIdentityPayload(currentUser.id, identityKeys);
    // The device id is already server-issued; only its keys are replaced.
    const deviceId = previous.deviceId;
    const certificate = await buildDeviceCert(
      {
        userId: currentUser.id,
        deviceId,
        messageSpki: deviceKeys.messageKeys.publicKey,
        signSpki: deviceKeys.signKeys.publicKey
      },
      identityKeys.selfSigning.privateKey
    );
    const { statement, signature } = await buildDeviceList(
      {
        userId: currentUser.id,
        epoch: 1,
        masterFingerprint: identity.masterFingerprint,
        devices: [
          {
            deviceId,
            messageFingerprint: await fingerprint(deviceKeys.messageKeys.publicKey),
            signFingerprint: await fingerprint(deviceKeys.signKeys.publicKey),
            status: 'certified',
            certifiedEpoch: 1
          }
        ]
      },
      identityKeys.master.privateKey
    );

    const body = {
      identity,
      device: {
        deviceId,
        name: deviceName(),
        messageSpki: deviceKeys.messageKeys.publicKey,
        signSpki: deviceKeys.signKeys.publicKey,
        certificate
      },
      deviceList: statement,
      statementSignature: signature
    };
    if (password) body.password = password;
    if (googleCredential) body.googleCredential = googleCredential;

    const result = await api.resetIdentity(body, deviceCredentials(previous));
    await assertStoredIdentity(currentUser.id, identityKeys, result.identity);
    if (result.device?.deviceId !== deviceId) {
      throw new Error('The server registered a different device');
    }
    if (
      !(await verifyDeviceList(
        result.deviceList.statement,
        result.deviceList.signature,
        identityKeys.master.publicKey
      ))
    ) {
      throw new Error('The server device list does not verify');
    }

    setToken(result.token);
    forgetBootstrapToken(currentUser.id);
    setBootstrapError(null);
    const next = {
      deviceId: result.device.deviceId,
      status: 'certified',
      messageKeys: deviceKeys.messageKeys,
      signKeys: deviceKeys.signKeys,
      identityKeys,
      identityCertificates: {
        selfSigningCert: result.identity.selfSigningCert,
        userSigningCert: result.identity.userSigningCert
      },
      deviceList: result.deviceList,
      certifiedEpoch: result.deviceList.epoch,
      deviceCertificate: result.device.certificate ?? null
    };
    await keyStore.setDeviceState(currentUser.id, next);
    setDeviceStateValue(next);
    setOwnKeys(next.messageKeys);
    setAuthEpoch((value) => value + 1);
    return result;
  }, []);

  const refreshDeviceState = useCallback(async () => {
    if (!user?.id || !deviceState?.deviceId) return deviceState;
    const data = await api.devices();
    const mine = data.devices.find((d) => d.deviceId === deviceState.deviceId);
    const list = data.deviceList ?? deviceState.deviceList;
    const masterSpki =
      deviceState.identityKeys?.master?.publicKey ?? deviceState.identityPublic?.master?.publicKey;
    // A certified reload must verify the MSK-signed list before it can replace
    // the trusted slot; an unverified list is refused, never persisted.
    if (
      list &&
      masterSpki &&
      !(await verifyDeviceList(list.statement, list.signature, masterSpki))
    ) {
      throw new Error('The server device list does not verify');
    }
    if (list?.statement && deviceState.deviceList?.statement) {
      const decision = decideListUpdate({
        isOwn: true,
        userInitiated: true,
        pinned: {
          epoch: deviceState.deviceList.statement.epoch,
          masterFingerprint: deviceState.deviceList.statement.masterFingerprint,
          statement: deviceState.deviceList.statement,
          statementHash: await listStatementHash(deviceState.deviceList.statement)
        },
        next: {
          statement: list.statement,
          epoch: list.statement.epoch,
          statementHash: await listStatementHash(list.statement)
        }
      });
      if (decision.action === 'block') {
        throw new Error(`Your own device list changed unexpectedly (${decision.reason}). Reload before sending.`);
      }
    }
    const next = {
      ...deviceState,
      status: mine?.status ?? deviceState.status,
      deviceList: list ?? null,
      certifiedEpoch: list?.epoch ?? deviceState.certifiedEpoch,
      deviceCertificate: mine?.certificate ?? deviceState.deviceCertificate ?? null
    };
    await keyStore.setDeviceState(user.id, next);
    setDeviceStateValue(next);
    return next;
  }, [user, deviceState]);

  const updateDeviceState = useCallback(
    async (next) => {
      if (!user?.id) return;
      await keyStore.setDeviceState(user.id, next);
      setDeviceStateValue(next);
    },
    [user]
  );

  const value = useMemo(
    () => ({
      user,
      ready,
      ownKeys,
      authError,
      bootstrapError,
      signup,
      login,
      logout,
      updateSelf,
      deviceState,
      deviceStatus: deviceState?.status ?? null,
      deviceId: deviceState?.deviceId ?? null,
      authEpoch,
      identityKeys: deviceState?.identityKeys ?? null,
      identityPublic: deviceState?.identityPublic ?? null,
      refreshDeviceState,
      setDeviceState: updateDeviceState,
      resetIdentity,
      pairingDelivered,
      pairingError,
      pairingSignal,
      openPairingSocket: ensurePairingSocket,
      startPairing,
      getPairing,
      joinPairing,
      getApproverCode,
      certifyDevice,
      sendIdentityBundle,
      closePairing
    }),
    [
      user,
      ready,
      ownKeys,
      authError,
      bootstrapError,
      signup,
      login,
      logout,
      updateSelf,
      deviceState,
      authEpoch,
      refreshDeviceState,
      updateDeviceState,
      resetIdentity,
      pairingDelivered,
      pairingError,
      pairingSignal,
      ensurePairingSocket,
      startPairing,
      getPairing,
      joinPairing,
      getApproverCode,
      certifyDevice,
      sendIdentityBundle,
      closePairing
    ]
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth() {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error('useAuth must be used inside AuthProvider');
  return ctx;
}

export function useOwnFingerprint() {
  const { ownKeys } = useAuth();
  const [fp, setFp] = useState('');
  useEffect(() => {
    let active = true;
    if (ownKeys?.publicKey) {
      fingerprint(ownKeys.publicKey).then((f) => {
        if (active) setFp(f);
      });
    }
    return () => {
      active = false;
    };
  }, [ownKeys]);
  return fp;
}
