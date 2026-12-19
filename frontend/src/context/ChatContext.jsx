import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from 'react';
import { io } from 'socket.io-client';
import { api, getToken } from '../lib/api.js';
import { API_BASE } from '../lib/config.js';
import { buildAad, fingerprint, openMessage, sealMessage } from '../lib/crypto.js';
import { buildRoleCert, signCanonical, verifyDeviceList } from '../lib/deviceCrypto.js';
import {
  openMessageV2,
  sealLegacySigned,
  sealMessageV2,
  verifyLegacySigned,
  verifyV2Message
} from '../lib/messageCrypto.js';
import { signSocketHandshake } from '../lib/requestSigning.js';
import {
  chooseSendShape,
  decideListUpdate,
  listStatementHash,
  markPeerIdentitySeen,
  missingPeerDeviceIds,
  peerIdentitySeen,
  verificationCanonical,
  verifiedPeerDevices,
  verifyPeerProfile,
  verifyVerificationRow
} from '../lib/peerTrust.js';
import { useAuth } from './AuthContext.jsx';

const ChatContext = createContext(null);

const TRUST_BLOCK_REASONS = new Set([
  'identity-changed',
  'identity-missing',
  'epoch-regression',
  'epoch-skip',
  'same-epoch-fork',
  'non-one-delta',
  'missing-statement-hash',
  'bad-device-list-signature',
  'device-list-missing',
  'device-list-user-mismatch'
]);

const TRUST_BLOCK_MESSAGES = {
  'identity-changed': 'This contact reset their identity. Verify their new safety number before sending.',
  'identity-missing': 'This contact’s identity is missing. Reload the conversation before sending.',
  'epoch-regression': 'This contact’s device list went backwards. Sending is blocked.',
  'epoch-skip': 'This contact’s device list skipped an epoch. Sending is blocked.',
  'same-epoch-fork': 'This contact’s device list changed without a new epoch. Sending is blocked.',
  'non-one-delta': 'This contact’s device list changed by more than one device. Sending is blocked.',
  'missing-statement-hash': 'This contact’s device list cannot be compared with the pinned copy. Sending is blocked.',
  'bad-device-list-signature': 'This contact’s device list signature does not verify. Sending is blocked.',
  'device-list-missing': 'This contact’s signed device list is missing. Sending is blocked.',
  'device-list-user-mismatch': 'This contact’s signed device list belongs to another account. Sending is blocked.'
};

function peerStorageKey(kind, userId, peerId) {
  return `cipher:${kind}:${userId}:${peerId}`;
}

function readJson(key) {
  try {
    const raw = localStorage.getItem(key);
    return raw ? JSON.parse(raw) : null;
  } catch {
    return null;
  }
}

function writeJson(key, value) {
  try {
    localStorage.setItem(key, JSON.stringify(value));
  } catch {
    /* storage unavailable; the in-memory pin still protects this session */
  }
}

function pinKey(userId, peerId) {
  return peerStorageKey('peer-pin', userId, peerId);
}

function verifiedKey(userId, peerId) {
  return peerStorageKey('verified-msk', userId, peerId);
}

function localVerified(userId, peerId, pin) {
  if (!pin?.masterFingerprint) return false;
  try {
    return localStorage.getItem(verifiedKey(userId, peerId)) === pin.masterFingerprint;
  } catch {
    return false;
  }
}

// A pre-upgrade verification entry was keyed by the old activeKey fingerprint.
// It is shown as history only and can never mark the account identity verified.
function legacyVerification(userId, peerId, pin) {
  try {
    const old = localStorage.getItem(peerStorageKey('verified', userId, peerId));
    return Boolean(old) && old !== pin?.masterFingerprint;
  } catch {
    return false;
  }
}

function noticeFor(decision) {
  if (decision.action !== 'notify') return null;
  return decision.reason === 'device-added'
    ? 'This contact added a device.'
    : 'This contact removed a device.';
}

// The self-contained chain a sender attaches to every authenticated envelope.
// The device certificate must be the exact one the server stored, so it is
// persisted by AuthContext rather than rebuilt on each send.
function markVerifiedSlot(userId, peerId, pin) {
  try {
    localStorage.setItem(verifiedKey(userId, peerId), pin.masterFingerprint);
  } catch {
    /* storage unavailable; the in-memory state still shows verified */
  }
}

// verifyV2Message expects the statement, not the { statement, signature,
// epoch } wrapper the server and the pin store use.
function messageVerifyPin(pin) {
  if (!pin) return null;
  return {
    masterSpki: pin.masterSpki,
    masterFingerprint: pin.masterFingerprint,
    deviceList: pin.deviceList?.statement ?? pin.deviceList
  };
}

async function buildSenderChain(state, userId) {
  if (!state?.deviceId || !state?.messageKeys?.publicKey || !state?.signKeys?.publicKey) {
    throw new Error('This device is not ready to send yet');
  }
  if (!state?.deviceCertificate) {
    throw new Error('This device is missing its certificate; reload the conversation');
  }
  const identity = state.identityKeys ?? state.identityPublic;
  if (!identity?.master?.publicKey || !identity?.selfSigning?.publicKey) {
    throw new Error('This device has no verified account identity; reload the conversation');
  }
  // A certified device that never received the bundle uses the public role
  // certificate verified at load instead of minting a new one.
  const selfSigningCert = state.identityKeys?.selfSigning?.privateKey
    ? await buildRoleCert(
        'self-signing',
        identity.selfSigning.publicKey,
        state.identityKeys.master.privateKey,
        userId
      )
    : identity.selfSigningCert;
  if (!selfSigningCert) throw new Error('This device has no verified account identity; reload the conversation');
  return {
    deviceId: state.deviceId,
    messageSpki: state.messageKeys.publicKey,
    signSpki: state.signKeys.publicKey,
    certificate: state.deviceCertificate,
    selfSigningSpki: identity.selfSigning.publicKey,
    selfSigningCert,
    masterFingerprint: await fingerprint(identity.master.publicKey)
  };
}

export function ChatProvider({ children }) {
  const { user, deviceState, setDeviceState, authEpoch } = useAuth();
  const [conversations, setConversations] = useState([]);
  const [selectedPeerId, setSelectedPeerId] = useState(null);
  const [peer, setPeer] = useState(null);
  const [messages, setMessages] = useState([]);
  const [hasOlder, setHasOlder] = useState(false);
  const [typingPeerId, setTypingPeerId] = useState(null);
  const [busy, setBusy] = useState(false);
  const [sendError, setSendError] = useState(null);
  const [loadError, setLoadError] = useState(null);
  const [keyWarning, setKeyWarning] = useState(null);
  const [peerVerified, setPeerVerified] = useState(false);
  const [legacyVerified, setLegacyVerified] = useState(false);
  const [peerNotice, setPeerNotice] = useState(null);
  const [deviceListError, setDeviceListError] = useState(null);
  const [disappearAfter, setDisappearAfterState] = useState(0);
  const [socketEpoch, setSocketEpoch] = useState(0);

  const socketRef = useRef(null);
  const typingTimer = useRef(null);
  const selectedRef = useRef(null);
  const userRef = useRef(null);
  const deviceStateRef = useRef(null);
  const peerRef = useRef(null);
  const peerPinRef = useRef(null);
  const ownDevicesRef = useRef([]);
  const ownListBlockedRef = useRef(false);
  const peerDeviceKeysRef = useRef(new Map());
  const verificationRowsRef = useRef(new Map());
  selectedRef.current = selectedPeerId;
  userRef.current = user;
  deviceStateRef.current = deviceState;
  peerRef.current = peer;

  const refreshConversations = useCallback(async () => {
    try {
      const data = await api.conversations();
      setConversations(data.conversations);
    } catch {
      /* keep last known list */
    }
  }, []);

  // Drop expired bubbles when their deadline passes, even if the server is
  // offline or the socket missed the TTL deletion.
  useEffect(() => {
    const deadlines = messages
      .filter((m) => m.expiresAt)
      .map((m) => new Date(m.expiresAt).getTime())
      .filter((t) => Number.isFinite(t));
    if (!deadlines.length) return undefined;
    const delay = Math.max(0, Math.min(...deadlines) - Date.now());
    const timer = setTimeout(
      () => {
        const now = Date.now();
        setMessages((prev) =>
          prev.filter((m) => !m.expiresAt || new Date(m.expiresAt).getTime() > now)
        );
      },
      Math.min(delay + 20, 2 ** 31 - 1)
    );
    return () => clearTimeout(timer);
  }, [messages]);

  const markUnreadInThread = useCallback(
    async (list) => {
      const unread = list.filter((m) => !m.mine && !m.read);
      await Promise.all(unread.map((m) => api.markRead(m.id).catch(() => null)));
      if (unread.length) refreshConversations();
    },
    [refreshConversations]
  );

  const rememberDeviceKeys = useCallback((list) => {
    const cache = peerDeviceKeysRef.current;
    for (const message of list ?? []) {
      const chain = message?.senderDevice;
      if (chain?.deviceId && chain?.messageSpki && String(message.senderId) !== String(userRef.current?.id)) {
        cache.set(chain.deviceId, chain.messageSpki);
      }
    }
  }, []);

  const rememberProfileDevices = useCallback(async (profile, deviceList) => {
    const statement = deviceList?.statement ?? deviceList;
    const verified = await verifiedPeerDevices(profile?.devices, statement);
    for (const device of verified) {
      peerDeviceKeysRef.current.set(device.deviceId, device.messageSpki);
    }
  }, []);

  const threadFor = useCallback((peerId, before, limit) => {
    const state = deviceStateRef.current;
    if (state?.deviceId && state?.signKeys?.privateKey) {
      return api.threadSigned(peerId, before, limit, {
        deviceId: state.deviceId,
        signPrivateKey: state.signKeys.privateKey
      });
    }
    return api.thread(peerId, before, limit);
  }, []);

  // Re-read the own device set, verify the signed list under the local MSK, and
  // only then let it replace the trusted device state.
  const loadOwnDevices = useCallback(async () => {
    const state = deviceStateRef.current;
    const userId = userRef.current?.id;
    if (!userId || !state?.deviceId) return null;

    const data = await api.devices();
    const list = data.deviceList ?? null;
    const masterSpki =
      state.identityKeys?.master?.publicKey ?? state.identityPublic?.master?.publicKey;

    if (list && masterSpki) {
      const verified = await verifyDeviceList(list.statement, list.signature, masterSpki);
      if (!verified) {
        ownListBlockedRef.current = true;
        setDeviceListError('The server device list does not verify');
        throw new Error('The server device list does not verify');
      }
    }

    if (list && state.deviceList?.statement) {
      const decision = decideListUpdate({
        isOwn: true,
        userInitiated: true,
        pinned: {
          epoch: state.deviceList.statement.epoch,
          masterFingerprint: state.deviceList.statement.masterFingerprint,
          statement: state.deviceList.statement,
          statementHash: await listStatementHash(state.deviceList.statement)
        },
        next: {
          statement: list.statement,
          epoch: list.statement.epoch,
          statementHash: await listStatementHash(list.statement)
        }
      });
      if (decision.action === 'block') {
        ownListBlockedRef.current = true;
        const message = `Your own device list changed unexpectedly (${decision.reason}). Reload before sending.`;
        setDeviceListError(message);
        throw new Error(message);
      }
    }

    ownListBlockedRef.current = false;
    setDeviceListError(null);
    ownDevicesRef.current = data.devices ?? [];

    const mine = data.devices?.find((d) => d.deviceId === state.deviceId);
    const trustedList = list ?? state.deviceList ?? null;
    const next = {
      ...state,
      status: mine?.status ?? state.status,
      deviceList: trustedList,
      certifiedEpoch: trustedList?.epoch ?? state.certifiedEpoch,
      deviceCertificate: mine?.certificate ?? state.deviceCertificate ?? null
    };
    if (
      next.status !== state.status ||
      next.deviceList?.epoch !== state.deviceList?.epoch ||
      next.deviceCertificate !== state.deviceCertificate
    ) {
      deviceStateRef.current = next;
      await setDeviceState(next);
    }
    return next;
  }, [setDeviceState]);

  // Verify and pin the peer profile. A pin is only replaced by a valid list at
  // the next epoch with exactly one change; anything else keeps the old pin and
  // blocks sending.
  const resolvePeerTrust = useCallback(
    async (profile) => {
      const userId = userRef.current?.id;
      if (!userId || !profile?.id) {
        return {
          pin: null,
          blocked: 'signed-out',
          identity: null,
          deviceList: null,
          identitySeen: false,
          verified: false,
          notice: null
        };
      }

      const stored = readJson(pinKey(userId, profile.id));
      const seen = peerIdentitySeen(userId, profile.id) || Boolean(stored);
      const verified = await verifyPeerProfile(profile, seen ? stored ?? { seen: true } : null);

      if (!verified.ok) {
        if (verified.identity) markPeerIdentitySeen(userId, profile.id);
        return {
          pin: stored,
          blocked: verified.reason,
          identity: verified.identity,
          deviceList: verified.deviceList,
          identitySeen: seen,
          verified: verified.reason === 'identity-changed'
            ? false
            : localVerified(userId, profile.id, stored),
          notice: null
        };
      }

      if (!verified.identity) {
        return {
          pin: null,
          blocked: null,
          identity: null,
          deviceList: null,
          identitySeen: false,
          verified: false,
          notice: null
        };
      }

      markPeerIdentitySeen(userId, profile.id);
      const statement = verified.deviceList.statement;
      const statementHash = await listStatementHash(statement);

      if (!stored || stored.masterFingerprint !== verified.identity.masterFingerprint) {
        if (stored) {
          return {
            pin: stored,
            blocked: 'identity-changed',
            identity: verified.identity,
            deviceList: verified.deviceList,
            identitySeen: true,
            verified: false,
            notice: null
          };
        }
        const pin = {
          masterSpki: verified.identity.masterSpki,
          masterFingerprint: verified.identity.masterFingerprint,
          identity: verified.identity,
          deviceList: verified.deviceList,
          epoch: statement.epoch,
          statementHash
        };
        writeJson(pinKey(userId, profile.id), pin);
        return {
          pin,
          blocked: null,
          identity: verified.identity,
          deviceList: verified.deviceList,
          identitySeen: true,
          verified: localVerified(userId, profile.id, pin),
          notice: null
        };
      }

      const decision = decideListUpdate({
        isOwn: false,
        pinned: { ...stored, statement: stored.deviceList?.statement ?? null },
        next: { statement, epoch: statement.epoch, statementHash }
      });

      if (decision.action === 'block') {
        return {
          pin: stored,
          blocked: decision.reason,
          identity: verified.identity,
          deviceList: verified.deviceList,
          identitySeen: true,
          verified: localVerified(userId, profile.id, stored),
          notice: null
        };
      }

      const pin = {
        ...stored,
        identity: verified.identity,
        deviceList: verified.deviceList,
        epoch: statement.epoch,
        statementHash
      };
      writeJson(pinKey(userId, profile.id), pin);
      return {
        pin,
        blocked: null,
        identity: verified.identity,
        deviceList: verified.deviceList,
        identitySeen: true,
        verified: localVerified(userId, profile.id, pin),
        notice: noticeFor(decision)
      };
    },
    []
  );

  const trackPeerKey = useCallback(
    async (peerId, spki, serverFingerprint) => {
      let fp = serverFingerprint || null;
      if (spki) {
        try {
          fp = await fingerprint(spki);
        } catch {
          /* keep the server fingerprint if the SPKI cannot be parsed */
        }
      }
      if (!user || !fp) return { fingerprint: fp, warning: false, verified: false };

      const seenSlot = peerStorageKey('seen-key', user.id, peerId);
      const changeSlot = peerStorageKey('key-change', user.id, peerId);
      const verifiedSlot = peerStorageKey('verified', user.id, peerId);
      const seen = localStorage.getItem(seenSlot);
      if (seen && seen !== fp) {
        localStorage.setItem(seenSlot, fp);
        localStorage.setItem(changeSlot, fp);
      } else if (!seen) {
        localStorage.setItem(seenSlot, fp);
      }

      const changed = localStorage.getItem(changeSlot) === fp;
      const verified = localStorage.getItem(verifiedSlot) === fp;
      return { fingerprint: fp, warning: changed && !verified, verified };
    },
    [user]
  );

  const trustWarning = useCallback((trust) => {
    if (!trust.blocked || !TRUST_BLOCK_REASONS.has(trust.blocked)) return null;
    return {
      fingerprint: trust.pin?.masterFingerprint ?? trust.identity?.masterFingerprint ?? null,
      reason: trust.blocked
    };
  }, []);

  const installTrust = useCallback(
    (profile, trust) => {
      if (selectedRef.current !== profile.id) return;
      peerPinRef.current = trust.pin;
      setPeerNotice(trust.notice);
      setPeer((current) => {
        if (!current || current.id !== profile.id) return current;
        return {
          ...current,
          username: profile.username ?? current.username,
          avatar: profile.avatar ?? current.avatar,
          publicKey: profile.publicKey?.spki ?? null,
          fingerprint:
            trust.pin?.masterFingerprint ?? current.fingerprint ?? profile.publicKey?.fingerprint ?? null,
          identity: trust.identity,
          deviceList: trust.deviceList,
          identitySeen: trust.identitySeen,
          blocked: trust.blocked
        };
      });
      setPeerVerified(trust.verified);
      setLegacyVerified(
        trust.identity ? legacyVerification(userRef.current?.id, profile.id, trust.pin) : false
      );
      setKeyWarning(trustWarning(trust));
    },
    [trustWarning]
  );

  const openPeer = useCallback(
    async (peerId) => {
      setBusy(true);
      setLoadError(null);
      setSelectedPeerId(peerId);
      setMessages([]);
      setDisappearAfterState(0);
      setPeerNotice(null);
      setKeyWarning(null);
      try {
        const [profileResult, thread] = await Promise.all([
          api.getUser(peerId),
          threadFor(peerId, null, 30)
        ]);
        const profile = profileResult.user;
        const trust = await resolvePeerTrust(profile);
        peerPinRef.current = trust.pin;
        await rememberProfileDevices(profile, trust.deviceList);
        await rememberDeviceKeys(thread.messages);

        let legacyKey = { fingerprint: null, warning: false, verified: false };
        if (!trust.identity) {
          legacyKey = await trackPeerKey(peerId, profile.publicKey?.spki, profile.publicKey?.fingerprint);
        }

        let verified = trust.verified;
        if (!verified && trust.pin && !trust.blocked) {
          const state = deviceStateRef.current;
          const devices = state?.deviceList?.statement?.devices ?? [];
          const signers = new Set(
            devices.filter((d) => d.status === 'certified').map((d) => d.deviceId)
          );
          const row = verificationRowsRef.current.get(peerId);
          if (
            row &&
            (await verifyVerificationRow(row, trust.pin, {
              userId: userRef.current?.id,
              uskSpki:
                state?.identityKeys?.userSigning?.publicKey ??
                state?.identityPublic?.userSigning?.publicKey,
              certifiedSigners: signers
            }))
          ) {
            markVerifiedSlot(userRef.current?.id, peerId, trust.pin);
            verified = true;
          }
        }

        setPeer({
          id: profile.id,
          username: profile.username,
          avatar: profile.avatar,
          publicKey: profile.publicKey?.spki || null,
          fingerprint: trust.pin?.masterFingerprint ?? legacyKey.fingerprint ?? null,
          identity: trust.identity,
          deviceList: trust.deviceList,
          identitySeen: trust.identitySeen,
          blocked: trust.blocked
        });
        setPeerNotice(trust.notice);
        setPeerVerified(trust.identity ? verified : Boolean(legacyKey.verified));
        setLegacyVerified(
          trust.identity ? legacyVerification(userRef.current?.id, peerId, trust.pin) : false
        );
        setKeyWarning(
          trustWarning(trust) ??
            (legacyKey.warning ? { fingerprint: legacyKey.fingerprint } : null)
        );
        const now = Date.now();
        const liveMessages = thread.messages.filter(
          (m) => !m.expiresAt || new Date(m.expiresAt).getTime() > now
        );
        setDisappearAfterState(thread.settings?.disappearAfter || 0);
        setMessages(liveMessages);
        setHasOlder(thread.messages.length === 30);
        await markUnreadInThread(liveMessages);
      } catch (err) {
        setPeer(null);
        peerPinRef.current = null;
        setLoadError(err.message);
      } finally {
        setBusy(false);
      }
    },
    [markUnreadInThread, rememberDeviceKeys, rememberProfileDevices, resolvePeerTrust, threadFor, trackPeerKey, trustWarning]
  );

  const closePeer = useCallback(() => {
    setSelectedPeerId(null);
    setPeer(null);
    setMessages([]);
    setDisappearAfterState(0);
    setSendError(null);
    setLoadError(null);
    setKeyWarning(null);
    setPeerVerified(false);
    setLegacyVerified(false);
    setPeerNotice(null);
    peerPinRef.current = null;
    peerDeviceKeysRef.current = new Map();
  }, []);

  // Local-only acceptance of a peer identity change: it records the new pin and
  // unblocks sending, but never marks the contact verified or uploads a USK
  // signature. Task 17 exposes the confirmation that calls this.
  const acceptPeerIdentity = useCallback(async (peerId) => {
    const target = peerId ?? peerRef.current?.id;
    const userId = userRef.current?.id;
    if (!target || !userId) return false;
    try {
      const { user: profile } = await api.getUser(target);
      const verified = await verifyPeerProfile(profile, null);
      if (!verified.ok || !verified.identity) {
        setSendError(verified.reason ?? 'The contact identity did not verify');
        return false;
      }
      markPeerIdentitySeen(userId, target);
      const statement = verified.deviceList.statement;
      const existing = readJson(pinKey(userId, target));
      const previousPin =
        existing && existing.masterFingerprint !== verified.identity.masterFingerprint
          ? existing
          : existing?.previousPin ?? null;
      const pin = {
        masterSpki: verified.identity.masterSpki,
        masterFingerprint: verified.identity.masterFingerprint,
        previousMasterFingerprint: previousPin?.masterFingerprint ?? null,
        previousPin,
        identity: verified.identity,
        deviceList: verified.deviceList,
        epoch: statement.epoch,
        statementHash: await listStatementHash(statement)
      };
      writeJson(pinKey(userId, target), pin);
      if (selectedRef.current === target) {
        peerPinRef.current = pin;
        setPeer((current) =>
          current && current.id === target
            ? {
                ...current,
                publicKey: profile.publicKey?.spki || null,
                fingerprint: pin.masterFingerprint,
                identity: verified.identity,
                deviceList: verified.deviceList,
                identitySeen: true,
                blocked: null
              }
            : current
        );
        setPeerVerified(false);
        setKeyWarning(null);
        setSendError(null);
      }
      return true;
    } catch (err) {
      setSendError(err.message);
      return false;
    }
  }, []);

  const markVerified = useCallback(async () => {
    // Verifying a contact who reset their identity must pin the new MSK first;
    // the old pin no longer matches what the dialog showed.
    if (keyWarning?.reason === 'identity-changed' && peer?.id) {
      if (!(await acceptPeerIdentity(peer.id))) return;
    }
    const pin = peerPinRef.current;
    if (user && peer && pin?.masterFingerprint) {
      try {
        localStorage.setItem(verifiedKey(user.id, peer.id), pin.masterFingerprint);
      } catch {
        /* storage unavailable */
      }
      setPeerVerified(true);
      setKeyWarning(null);
      setLegacyVerified(false);

      // Sync the verification across our own devices: a USK signature over the
      // pinned peer MSK, signed by this certified device. Local verification
      // stands even if the upload fails.
      const state = deviceStateRef.current;
      const usk = state?.identityKeys?.userSigning;
      const own = state?.deviceList?.statement?.devices?.find(
        (entry) => entry.deviceId === state.deviceId
      );
      if (
        usk?.privateKey &&
        state?.signKeys?.privateKey &&
        pin.identity?.masterSpki &&
        own &&
        Number.isInteger(own.certifiedEpoch)
      ) {
        try {
          const signature = await signCanonical(
            usk.privateKey,
            verificationCanonical({
              userId: user.id,
              peerId: peer.id,
              peerMasterSpki: pin.identity.masterSpki,
              signerDeviceId: state.deviceId,
              deviceEpoch: own.certifiedEpoch
            })
          );
          const result = await api.putVerification(
            peer.id,
            { peerMasterFingerprint: pin.masterFingerprint, signature },
            { deviceId: state.deviceId, signPrivateKey: state.signKeys.privateKey }
          );
          if (result?.verification) {
            verificationRowsRef.current.set(String(peer.id), result.verification);
          }
        } catch {
          /* the local mark still stands; a later verification can retry */
        }
      }
      return;
    }
    if (!user || !peer?.fingerprint) return;
    localStorage.setItem(peerStorageKey('verified', user.id, peer.id), peer.fingerprint);
    localStorage.removeItem(peerStorageKey('key-change', user.id, peer.id));
    setPeerVerified(true);
    setKeyWarning(null);
    setLegacyVerified(false);
  }, [user, peer, keyWarning, acceptPeerIdentity]);

  const loadOlder = useCallback(async () => {
    if (!peer || messages.length === 0) return;
    const oldest = messages[0];
    try {
      const data = await threadFor(peer.id, oldest.id, 30);
      rememberDeviceKeys(data.messages);
      setMessages((prev) => [...data.messages, ...prev]);
      setHasOlder(data.messages.length === 30);
    } catch {
      /* no-op */
    }
  }, [peer, messages, rememberDeviceKeys, threadFor]);

  // Refetch the peer profile after a list change, re-run the pin decision, and
  // rebuild the certified-device key cache. Used before sealing when a new
  // device has no cached SPKI, and once on a 409.
  const refreshPeerTrust = useCallback(
    async (peerId) => {
      const { user: freshProfile } = await api.getUser(peerId);
      const trust = await resolvePeerTrust(freshProfile);
      await rememberProfileDevices(freshProfile, trust.deviceList);
      installTrust(freshProfile, trust);
      if (trust.blocked) throw new Error(TRUST_BLOCK_MESSAGES[trust.blocked] ?? 'Sending is blocked');
      if (!trust.pin) throw new Error('This contact’s device list is not available');
      return trust.pin;
    },
    [installTrust, rememberProfileDevices, resolvePeerTrust]
  );

  const sendV2 = useCallback(
    async (text, activePeer) => {
      const build = async (state, pin) => {
        const userId = userRef.current?.id;
        if (ownListBlockedRef.current) {
          throw new Error('Your device list could not be verified; reload the conversation');
        }
        const ownIdentity = state?.identityKeys ?? state?.identityPublic;
        if (!ownIdentity?.master?.publicKey) throw new Error('Your identity is not ready');
        const ownList = state.deviceList;
        if (!ownList?.statement) throw new Error('Your device list is not ready; reload the conversation');
        if (!(await verifyDeviceList(ownList.statement, ownList.signature, ownIdentity.master.publicKey))) {
          ownListBlockedRef.current = true;
          setDeviceListError('The server device list does not verify');
          throw new Error('Your device list could not be verified; reload the conversation');
        }
        if (!pin?.deviceList?.statement) {
          throw new Error('This contact’s device list is not verified; reopen the conversation');
        }

        if (!ownDevicesRef.current?.length) await loadOwnDevices();
        const ownDevices = ownDevicesRef.current ?? [];
        if (!ownDevices.length) throw new Error('Your device list could not be loaded');

        const devices = [];
        const addDevice = async (deviceUserId, entry, messageSpki) => {
          if ((await fingerprint(messageSpki)) !== entry.messageFingerprint) {
            throw new Error('A device key does not match the signed device list; sending is blocked');
          }
          devices.push({
            userId: deviceUserId,
            deviceId: entry.deviceId,
            messageSpki,
            status: 'certified'
          });
        };

        for (const entry of ownList.statement.devices) {
          if (entry.status !== 'certified') continue;
          const device = ownDevices.find(
            (d) => d.deviceId === entry.deviceId && d.status === 'certified' && d.messageSpki
          );
          if (!device) throw new Error('Your device list is missing a device key; reload the conversation');
          await addDevice(userId, entry, device.messageSpki);
        }
        for (const entry of pin.deviceList.statement.devices) {
          if (entry.status !== 'certified') continue;
          const messageSpki = peerDeviceKeysRef.current.get(entry.deviceId);
          if (!messageSpki) {
            throw new Error(
              'This contact has a device this browser cannot address yet. Reload after they send a message.'
            );
          }
          await addDevice(activePeer.id, entry, messageSpki);
        }

        const senderDevice = await buildSenderChain(state, userId);
        const senderEpoch = ownList.statement.epoch;
        const recipientEpoch = pin.deviceList.statement.epoch;
        const sealed = await sealMessageV2({
          text,
          senderId: userId,
          recipientId: activePeer.id,
          senderDevice,
          devices,
          senderEpoch,
          recipientEpoch,
          signPrivateKey: state.signKeys.privateKey
        });
        return {
          ...sealed,
          senderDeviceId: state.deviceId,
          senderEpoch,
          recipientEpoch,
          senderDevice
        };
      };

      let state = deviceStateRef.current;
      let pin = peerPinRef.current;

      // profile:update carries the signed list but not device SPKIs. If the
      // pinned list already has a certified device with no cached key (a peer
      // just added one), refresh before sealing; a pre-POST throw would never
      // reach the 409 retry below.
      const missing = missingPeerDeviceIds(
        pin?.deviceList?.statement,
        peerDeviceKeysRef.current.keys()
      );
      if (missing.length) pin = await refreshPeerTrust(activePeer.id);

      let body = await build(state, pin);
      try {
        return await api.sendMessage(activePeer.id, body);
      } catch (err) {
        if (err.status !== 409) throw err;

        state = (await loadOwnDevices()) ?? deviceStateRef.current;
        pin = await refreshPeerTrust(activePeer.id);

        body = await build(state, pin);
        try {
          return await api.sendMessage(activePeer.id, body);
        } catch (retryError) {
          if (retryError.status === 409) {
            throw new Error('Device list changed; reload the conversation');
          }
          throw retryError;
        }
      }
    },
    [loadOwnDevices, refreshPeerTrust]
  );

  const send = useCallback(
    async (text) => {
      const activePeer = peerRef.current;
      const state = deviceStateRef.current;
      if (!activePeer || !state || !user || busy) return false;

      const shape = chooseSendShape(
        {
          identitySeen: activePeer.identitySeen,
          identity: activePeer.identity,
          blocked: activePeer.blocked,
          legacySupported: Boolean(activePeer.publicKey)
        },
        {
          identity: state.identityKeys ?? state.identityPublic,
          legacySupported: Boolean(state.messageKeys?.publicKey)
        }
      );

      if (shape === 'blocked') {
        const reason = activePeer.blocked;
        setSendError(TRUST_BLOCK_MESSAGES[reason] ?? 'Sending is blocked until this contact is verified');
        return false;
      }
      if (shape === 'legacy' && !activePeer.publicKey) {
        setSendError('Recipient has not set up encryption yet');
        return false;
      }

      setBusy(true);
      setSendError(null);
      try {
        let result;
        if (shape === 'v2') {
          result = await sendV2(text, activePeer);
        } else if (shape === 'legacy-signed') {
          if (!activePeer.publicKey) throw new Error('Recipient has not set up encryption yet');
          if (ownListBlockedRef.current) throw new Error('Your device list could not be verified; reload the conversation');
          const ownList = state.deviceList;
          if (!ownList?.statement) throw new Error('Your device list is not ready; reload the conversation');
          const senderDevice = await buildSenderChain(state, user.id);
          const sealed = await sealLegacySigned({
            text,
            ownSpki: state.messageKeys.publicKey,
            peerSpki: activePeer.publicKey,
            ids: { senderId: user.id, recipientId: activePeer.id },
            senderDevice,
            senderEpoch: ownList.statement.epoch,
            signPrivateKey: state.signKeys.privateKey
          });
          result = await api.sendMessage(activePeer.id, { ...sealed, senderDevice });
        } else {
          const sealed = await sealMessage(text, state.messageKeys.publicKey, activePeer.publicKey, {
            senderId: user.id,
            recipientId: activePeer.id
          });
          result = await api.sendMessage(activePeer.id, sealed);
        }

        if (!socketRef.current?.connected) {
          setMessages((prev) => [...prev, result.message]);
          refreshConversations();
        }
        return true;
      } catch (err) {
        setSendError(err.message);
        return false;
      } finally {
        setBusy(false);
      }
    },
    [busy, refreshConversations, sendV2, user]
  );

  const setDisappearAfter = useCallback(async (seconds) => {
    const activePeer = peerRef.current;
    if (!activePeer) return false;
    const state = deviceStateRef.current;
    const device =
      state?.deviceId && state?.signKeys?.privateKey
        ? { deviceId: state.deviceId, signPrivateKey: state.signKeys.privateKey }
        : undefined;
    try {
      const res = await api.setDisappearing(activePeer.id, seconds, device);
      setDisappearAfterState(res.disappearAfter);
      return true;
    } catch (err) {
      setSendError(err.message);
      return false;
    }
  }, []);

  const deleteMessage = useCallback(async (id) => {
    const state = deviceStateRef.current;
    const device =
      state?.deviceId && state?.signKeys?.privateKey
        ? { deviceId: state.deviceId, signPrivateKey: state.signKeys.privateKey }
        : undefined;
    try {
      const res = await api.deleteMessage(id, device);
      setMessages((prev) =>
        prev.map((m) => (m.id === id ? { ...m, ...res.message, mine: m.mine } : m))
      );
      return true;
    } catch (err) {
      setSendError(err.message);
      return false;
    }
  }, []);

  const readMessage = useCallback(
    async (message) => {
      const activePeer = peerRef.current;
      const state = deviceStateRef.current;
      if (!message || !state?.deviceId || !state?.messageKeys?.privateKey) {
        return { locked: 'no-key' };
      }
      const ownId = userRef.current?.id;
      const peerId = activePeer?.id;
      const senderId = message.senderId || (message.mine ? ownId : peerId);
      const recipientId = message.recipientId || (message.mine ? peerId : ownId);
      const ownSender = Boolean(ownId) && String(senderId) === String(ownId);
      // Thread docs omit participant ids; reattach the inferred ones so the v2
      // AAD/header can be rebuilt exactly as the sender sealed it.
      const envelope = { ...message, senderId, recipientId };

      if (message.payload?.v === 2) {
        const opened = await openMessageV2(envelope, {
          myUserId: ownId,
          myDeviceId: state.deviceId,
          privateKey: state.messageKeys.privateKey
        });
        if (opened.locked === 'missing-copy') {
          // Distinguish an omitted certified device from a copy sealed before
          // this device was approved. The epoch is the recipient list the
          // sender sealed against; certifiedEpoch is when this device joined.
          const ownEntry = state.deviceList?.statement?.devices?.find(
            (entry) => entry.deviceId === state.deviceId
          );
          const certifiedEpoch = ownEntry?.certifiedEpoch ?? state.certifiedEpoch ?? null;
          const recipientEpoch = Number.isInteger(message.recipientEpoch)
            ? message.recipientEpoch
            : null;
          const omitted =
            Number.isInteger(certifiedEpoch) &&
            recipientEpoch !== null &&
            certifiedEpoch <= recipientEpoch;
          return {
            locked: omitted ? 'omitted-device' : opened.locked,
            recipientEpoch,
            certifiedEpoch
          };
        }
        if (opened.locked) return { locked: opened.locked };

        const pin = peerPinRef.current;
        let verifyPin = messageVerifyPin(pin);
        const ownIdentity = state.identityKeys ?? state.identityPublic;
        if (ownSender) {
          if (!ownIdentity?.master?.publicKey || !state.deviceList?.statement) {
            return { text: opened.text, state: 'quarantine' };
          }
          verifyPin = {
            masterSpki: ownIdentity.master.publicKey,
            masterFingerprint: await fingerprint(ownIdentity.master.publicKey),
            deviceList: state.deviceList.statement
          };
        }

        const verdict = await verifyV2Message(envelope, verifyPin);
        let display = 'quarantine';
        if (verdict === 'verified') display = 'verified';
        else if (verdict === 'device-removed') display = 'device-removed';

        if (!ownSender) {
          const pinnedFingerprint = verifyPin?.masterFingerprint;
          const currentFingerprint = activePeer?.identity?.masterFingerprint;
          if (
            display === 'verified' &&
            pinnedFingerprint &&
            currentFingerprint &&
            pinnedFingerprint !== currentFingerprint
          ) {
            display = 'previous-identity';
          }
          if (display !== 'verified' && display !== 'device-removed' && pin?.previousPin) {
            const previousVerdict = await verifyV2Message(envelope, messageVerifyPin(pin.previousPin));
            if (previousVerdict === 'verified' || previousVerdict === 'device-removed') {
              display = 'previous-identity';
            }
          }
        }
        return { text: opened.text, state: display };
      }

      const copy = message.mine ? message.payload?.forSender : message.payload?.forRecipient;
      const aad =
        message.nonce && message.keyId
          ? buildAad({ senderId, recipientId, keyId: message.keyId, nonce: message.nonce })
          : null;
      const opened = await openMessage(copy, state.messageKeys.privateKey, aad);
      if (opened.locked) return { locked: opened.locked };

      const pin = peerPinRef.current;
      let senderIdentity = pin;
      if (ownSender) {
        const ownIdentity = state.identityKeys ?? state.identityPublic;
        senderIdentity = ownIdentity?.master?.publicKey
          ? {
              masterSpki: ownIdentity.master.publicKey,
              masterFingerprint: await fingerprint(ownIdentity.master.publicKey)
            }
          : null;
      }

      let display = 'legacy-unauthenticated';
      if (message.senderDevice && senderIdentity?.masterSpki) {
        let verified = false;
        try {
          verified = await verifyLegacySigned(message, senderIdentity);
        } catch {
          verified = false;
        }
        if (verified) {
          display = 'legacy-device-verified';
        } else if (!ownSender && pin?.previousPin) {
          try {
            display = (await verifyLegacySigned(message, pin.previousPin))
              ? 'previous-identity'
              : 'quarantine';
          } catch {
            display = 'quarantine';
          }
        } else {
          display = 'quarantine';
        }
      }
      return { text: opened.text, state: display };
    },
    []
  );

  const emitTyping = useCallback(
    (_peerId, state) => {
      if (socketRef.current?.connected && user) {
        socketRef.current.emit('typing', { to: _peerId, state });
      }
    },
    [user]
  );

  // Refresh own device list on mount so the certificate and certified device
  // keys used for v2 wrapping are present (legacy IndexedDB states lack them).
  useEffect(() => {
    if (!user?.id || !deviceState?.deviceId) return;
    loadOwnDevices().catch(() => {
      /* blocked list is surfaced on send */
    });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [user?.id, deviceState?.deviceId, authEpoch]);

  // Apply synced verification signatures on load. A row is our own outgoing USK
  // signature; it counts only when its signer is still certified in our signed
  // list and it verifies with our own user-signing key against the pinned peer.
  useEffect(() => {
    if (!user?.id || !deviceState?.deviceList?.epoch) return;
    let cancelled = false;

    async function applyVerifications() {
      const state = deviceStateRef.current;
      const masterSpki =
        state?.identityKeys?.master?.publicKey ?? state?.identityPublic?.master?.publicKey;
      const uskSpki =
        state?.identityKeys?.userSigning?.publicKey ?? state?.identityPublic?.userSigning?.publicKey;
      const list = state?.deviceList;
      if (!masterSpki || !uskSpki || !list?.statement) return;
      if (!(await verifyDeviceList(list.statement, list.signature, masterSpki))) return;

      const certifiedSigners = new Set(
        list.statement.devices.filter((d) => d.status === 'certified').map((d) => d.deviceId)
      );
      const { verifications } = await api.verifications();
      verificationRowsRef.current = new Map(
        (verifications ?? []).map((row) => [String(row.peerId), row])
      );

      for (const row of verifications ?? []) {
        if (!certifiedSigners.has(row.signerDeviceId)) continue;
        const pin = readJson(pinKey(user.id, row.peerId));
        if (!pin || pin.masterFingerprint !== row.peerMasterFingerprint) continue;

        if (
          await verifyVerificationRow(row, pin, {
            userId: user.id,
            uskSpki,
            certifiedSigners
          })
        ) {
          markVerifiedSlot(user.id, row.peerId, pin);
          if (!cancelled && selectedRef.current === row.peerId) {
            setPeerVerified(true);
            setKeyWarning(null);
            setLegacyVerified(false);
          }
        }
      }
    }

    applyVerifications().catch(() => {
      /* verification sync is best-effort */
    });
    return () => {
      cancelled = true;
    };
  }, [user?.id, deviceState?.deviceList?.epoch, deviceState?.status]);

  useEffect(() => {
    if (!user?.id) return undefined;
    let disposed = false;
    let socket = null;

    async function connect() {
      const state = deviceStateRef.current;
      const token = getToken();
      if (!token || state?.status === 'revoked') return;
      if (disposed) return;

      socket = io(API_BASE || window.location.origin, {
        // Rebuild the device signature on every attempt so a reconnect never
        // replays a stale timestamp or nonce.
        auth: (callback) => {
          const currentToken = getToken();
          const currentState = deviceStateRef.current;
          if (!currentToken) {
            callback({});
            return;
          }
          if (currentState?.deviceId && currentState?.signKeys?.privateKey) {
            signSocketHandshake({
              deviceId: currentState.deviceId,
              token: currentToken,
              signPrivateKey: currentState.signKeys.privateKey
            })
              .then((handshake) => callback({ token: currentToken, ...handshake }))
              .catch(() => callback({ token: currentToken }));
            return;
          }
          callback({ token: currentToken });
        },
        transports: ['websocket']
      });
      socketRef.current = socket;

      socket.on('connect', () => refreshConversations());
      socket.on('message:new', (message) => {
        rememberDeviceKeys([message]);
        const open = selectedRef.current;
        const isForOpen =
          (message.mine ? String(message.recipientId) : String(message.senderId)) === open;
        if (open && isForOpen) {
          setMessages((prev) => [...prev, message]);
        }
        refreshConversations();
      });
      socket.on('read:update', ({ id }) => {
        setMessages((prev) => prev.map((m) => (m.id === id ? { ...m, read: true } : m)));
        refreshConversations();
      });
      socket.on('message:deleted', (message) => {
        if (!message?.id) return;
        setMessages((prev) =>
          prev.map((m) =>
            m.id === message.id ? { ...m, ...message, mine: m.mine ?? message.mine } : m
          )
        );
        refreshConversations();
      });
      socket.on('conversation:settings', ({ peerId, disappearAfter: value }) => {
        if (String(selectedRef.current) === String(peerId)) {
          setDisappearAfterState(Number.isInteger(value) ? value : 0);
        }
      });
      socket.on('profile:update', async (profile) => {
        try {
          const trust = await resolvePeerTrust(profile);
          await rememberProfileDevices(profile, trust.deviceList);
          installTrust(profile, trust);
        } catch {
          /* keep the pinned state on a failed refresh */
        }
        refreshConversations();
      });
      socket.on('device:certified', async (device) => {
        const previous = deviceStateRef.current;
        try {
          const next = await loadOwnDevices();
          if (next && device?.deviceId === previous?.deviceId && next.status !== previous?.status) {
            setSocketEpoch((value) => value + 1);
          }
        } catch {
          /* blocked list is surfaced on send */
        }
      });
      socket.on('device:revoked', async (payload) => {
        const previous = deviceStateRef.current;
        // The revoked device's session is revoked too, so it cannot ask the
        // server for its status; trust the socket event for our own device.
        if (payload?.deviceId === previous?.deviceId) {
          const next = { ...previous, status: 'revoked' };
          deviceStateRef.current = next;
          try {
            await setDeviceState(next);
          } catch {
            /* storage unavailable; the in-memory state still shows revoked */
          }
          socketRef.current?.disconnect();
          setSocketEpoch((value) => value + 1);
          return;
        }
        try {
          const next = await loadOwnDevices();
          if (next && payload?.deviceId === previous?.deviceId && next.status !== previous?.status) {
            socketRef.current?.disconnect();
            setSocketEpoch((value) => value + 1);
          }
        } catch {
          /* blocked list is surfaced on send */
        }
      });
      socket.on('typing', ({ from }) => {
        setTypingPeerId(from);
        clearTimeout(typingTimer.current);
        typingTimer.current = setTimeout(() => setTypingPeerId(null), 1600);
      });
      socket.on('connect_error', () => {
        /* wait for the next reconnect attempt */
      });
    }

    connect();
    return () => {
      disposed = true;
      clearTimeout(typingTimer.current);
      socket?.disconnect();
      if (socketRef.current === socket) socketRef.current = null;
    };
  }, [
    user?.id,
    deviceState?.deviceId,
    authEpoch,
    socketEpoch,
    refreshConversations,
    resolvePeerTrust,
    rememberDeviceKeys,
    rememberProfileDevices,
    installTrust,
    loadOwnDevices,
    setDeviceState
  ]);

  const value = useMemo(
    () => ({
      conversations,
      selectedPeerId,
      peer,
      messages,
      hasOlder,
      typingPeerId,
      busy,
      sendError,
      loadError,
      keyWarning,
      peerVerified,
      legacyVerified,
      peerNotice,
      deviceListError,
      disappearAfter,
      openPeer,
      closePeer,
      loadOlder,
      send,
      emitTyping,
      markVerified,
      acceptPeerIdentity,
      setDisappearAfter,
      deleteMessage,
      readMessage,
      refreshConversations
    }),
    [
      conversations,
      selectedPeerId,
      peer,
      messages,
      hasOlder,
      typingPeerId,
      busy,
      sendError,
      loadError,
      keyWarning,
      peerVerified,
      legacyVerified,
      peerNotice,
      deviceListError,
      disappearAfter,
      openPeer,
      closePeer,
      loadOlder,
      send,
      emitTyping,
      markVerified,
      acceptPeerIdentity,
      setDisappearAfter,
      deleteMessage,
      readMessage,
      refreshConversations
    ]
  );

  return <ChatContext.Provider value={value}>{children}</ChatContext.Provider>;
}

export function useChat() {
  return useContext(ChatContext);
}
