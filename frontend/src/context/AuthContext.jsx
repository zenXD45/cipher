import { createContext, useCallback, useContext, useEffect, useMemo, useState } from 'react';
import { api, setToken, tokenPresent } from '../lib/api.js';
import * as keyStore from '../lib/keyStore.js';
import { canon } from '../lib/canonical.js';
import { fingerprint, fromB64, importPrivateKey } from '../lib/crypto.js';
import {
  buildDeviceCert,
  buildDeviceList,
  buildRoleCert,
  generateDeviceKeys,
  generateIdentityKeys,
  verifyCanonical,
  verifyDeviceList
} from '../lib/deviceCrypto.js';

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

function withSettings(storedUser) {
  return {
    ...storedUser,
    settings: {
      readReceipts: storedUser.settings?.readReceipts !== false,
      typingIndicators: storedUser.settings?.typingIndicators !== false
    }
  };
}

export function AuthProvider({ children }) {
  const [user, setUser] = useState(null);
  const [ready, setReady] = useState(false);
  const [ownKeys, setOwnKeys] = useState(null);
  const [deviceState, setDeviceStateValue] = useState(null);
  const [authError, setAuthError] = useState(null);

  const bootstrap = useCallback(async (storedUser, issuedBootstrapToken = null) => {
    const userId = storedUser.id;
    if (issuedBootstrapToken) rememberBootstrapToken(userId, issuedBootstrapToken);

    // 1. Load the v2 slot, or migrate the pre-device RSA pair.
    let state = await keyStore.getDeviceState(userId);
    if (!state) {
      const legacy = await keyStore.getUserKey(userId);
      state = legacy ? keyStore.migrateLegacyKeys(legacy) : blankState();
    }

    // 2. Ensure device keys (reusing the legacy RSA key) and identity keys.
    if (!state.messageKeys?.privateKey || !state.signKeys?.privateKey) {
      const generated = await generateDeviceKeys();
      if (!state.messageKeys?.privateKey) state.messageKeys = generated.messageKeys;
      if (!state.signKeys?.privateKey) state.signKeys = generated.signKeys;
    }
    if (!state.identityKeys?.master?.privateKey) {
      state.identityKeys = await generateIdentityKeys();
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

    // An already-certified browser must still hold the identity root it claims.
    if (device.status === 'certified') {
      await assertStoredIdentity(userId, state.identityKeys, profile.identity);
      const storedList = profile.deviceList ?? state.deviceList;
      if (
        storedList &&
        !(await verifyDeviceList(storedList.statement, storedList.signature, state.identityKeys.master.publicKey))
      ) {
        throw new Error('The server device list does not verify');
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
        throw new Error(
          'This browser does not hold the key this account was created with. Reset your identity from an approved device.'
        );
      }
      proof = { challengeId, challenge };
    } else if (token) {
      proof = { bootstrapToken: token };
    } else {
      throw new Error('Sign in again to finish setting up this account');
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
      if (!tokenPresent()) {
        setReady(true);
        return;
      }
      try {
        const { user: storedUser } = await api.me();
        if (cancelled) return;
        await bootstrap(storedUser);
        if (cancelled) return;
        setUser(withSettings(storedUser));
      } catch {
        setToken(null);
      }
      if (!cancelled) setReady(true);
    }
    restore();
    const onUnauth = () => {
      setToken(null);
      setUser(null);
      setOwnKeys(null);
      setDeviceStateValue(null);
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
      await bootstrap(data.user, data.bootstrapToken);
      setUser(withSettings(data.user));
      setReady(true);
    },
    [bootstrap]
  );

  const logout = useCallback(() => {
    if (user?.id) forgetBootstrapToken(user.id);
    api.logout().catch(() => {});
    setToken(null);
    setUser(null);
    setOwnKeys(null);
    setDeviceStateValue(null);
  }, [user]);

  const updateSelf = useCallback((patch) => {
    setUser((u) => (u ? { ...u, ...patch } : u));
  }, []);

  const refreshDeviceState = useCallback(async () => {
    if (!user?.id || !deviceState?.deviceId) return deviceState;
    const data = await api.devices();
    const mine = data.devices.find((d) => d.deviceId === deviceState.deviceId);
    const list = data.deviceList ?? deviceState.deviceList;
    // A certified reload must verify the MSK-signed list before it can replace
    // the trusted slot; an unverified list is refused, never persisted.
    if (
      list &&
      deviceState.identityKeys?.master?.publicKey &&
      !(await verifyDeviceList(list.statement, list.signature, deviceState.identityKeys.master.publicKey))
    ) {
      throw new Error('The server device list does not verify');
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
      signup,
      login,
      logout,
      updateSelf,
      deviceState,
      deviceStatus: deviceState?.status ?? null,
      deviceId: deviceState?.deviceId ?? null,
      identityKeys: deviceState?.identityKeys ?? null,
      refreshDeviceState,
      setDeviceState: updateDeviceState
    }),
    [
      user,
      ready,
      ownKeys,
      authError,
      signup,
      login,
      logout,
      updateSelf,
      deviceState,
      refreshDeviceState,
      updateDeviceState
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
