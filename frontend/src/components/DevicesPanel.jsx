import { useCallback, useEffect, useState } from 'react';
import { Plus, ShieldAlert } from 'lucide-react';
import PairingDialog from './PairingDialog.jsx';
import ResetIdentityDialog from './ResetIdentityDialog.jsx';
import { Button } from './ui/button.jsx';
import { useAuth } from '../context/AuthContext.jsx';
import { api } from '../lib/api.js';
import { fingerprint } from '../lib/crypto.js';
import { buildDeviceList } from '../lib/deviceCrypto.js';

const STATUS_ORDER = { certified: 0, pending: 1, revoked: 2 };
const STATUS_LABEL = { certified: 'Certified', pending: 'Pending', revoked: 'Revoked' };

function grouped(value) {
  return value ? value.match(/.{1,8}/g).join(' ') : '…';
}

function lastSeen(value) {
  if (!value) return 'Last seen unknown';
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return 'Last seen unknown';
  return `Last seen ${date.toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' })}`;
}

export default function DevicesPanel() {
  const { deviceState, deviceId, refreshDeviceState } = useAuth();
  const [devices, setDevices] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [busyId, setBusyId] = useState(null);
  const [pairingOpen, setPairingOpen] = useState(false);
  const [resetOpen, setResetOpen] = useState(false);
  const [identityFingerprint, setIdentityFingerprint] = useState('');

  const load = useCallback(async () => {
    const data = await api.devices();
    setDevices(data.devices ?? []);
  }, []);

  useEffect(() => {
    let active = true;
    load()
      .catch((err) => {
        if (active) setError(err.message);
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [load, deviceState?.status, deviceState?.certifiedEpoch]);

  useEffect(() => {
    let active = true;
    const spki =
      deviceState?.identityKeys?.master?.publicKey ??
      deviceState?.identityPublic?.master?.publicKey;
    if (!spki) return undefined;
    fingerprint(spki).then((value) => {
      if (active) setIdentityFingerprint(value);
    });
    return () => {
      active = false;
    };
  }, [
    deviceState?.identityKeys?.master?.publicKey,
    deviceState?.identityPublic?.master?.publicKey
  ]);

  async function revoke(device) {
    if (busyId || device.deviceId === deviceId) return;
    setBusyId(device.deviceId);
    setError('');
    try {
      const credentials = {
        deviceId,
        signPrivateKey: deviceState?.signKeys?.privateKey
      };
      if (device.status === 'pending') {
        // Pending devices are not in the signed list, so denial carries no
        // list statement and does not advance the epoch.
        await api.revokeDevice(device.deviceId, {}, credentials);
      } else {
        const previous = deviceState?.deviceList?.statement;
        if (!previous) throw new Error('Your signed device list is not available');
        if (!deviceState?.identityKeys?.master?.privateKey) {
          throw new Error(
            'This device is missing the account identity keys, so it cannot revoke devices. Sign in on a device that has them, or reset the identity.'
          );
        }
        const rows = previous.devices.map((entry) => {
          const row = {
            deviceId: entry.deviceId,
            messageFingerprint: entry.messageFingerprint,
            signFingerprint: entry.signFingerprint,
            status: entry.status,
            certifiedEpoch: entry.certifiedEpoch
          };
          return entry.deviceId === device.deviceId ? { ...row, status: 'revoked' } : row;
        });
        const { statement, signature } = await buildDeviceList(
          {
            userId: previous.userId,
            epoch: previous.epoch + 1,
            masterFingerprint: previous.masterFingerprint,
            devices: rows
          },
          deviceState.identityKeys.master.privateKey
        );
        await api.revokeDevice(
          device.deviceId,
          { deviceList: statement, statementSignature: signature },
          credentials
        );
      }
      await refreshDeviceState();
      await load();
    } catch (err) {
      // A 409 on the last certified device is the server's ruling; show it.
      setError(err.message);
    } finally {
      setBusyId(null);
    }
  }

  const sorted = [...devices].sort((a, b) => {
    const current = Number(b.deviceId === deviceId) - Number(a.deviceId === deviceId);
    if (current) return current;
    return (STATUS_ORDER[a.status] ?? 3) - (STATUS_ORDER[b.status] ?? 3);
  });

  return (
    <div className="devices-panel space-y-3">
      {identityFingerprint ? (
        <div className="rounded-[9px] border border-line bg-bg p-3">
          <span className="text-[11.5px] font-medium text-ink-muted">Account identity</span>
          <p
            className="mt-1 break-all font-mono text-[12.5px] leading-[1.7] tracking-[0.05em] tabular-nums text-ink"
            aria-label="Your identity fingerprint"
          >
            {grouped(identityFingerprint)}
          </p>
        </div>
      ) : null}

      {loading ? (
        <p role="status" className="text-[12.5px] text-ink-faint">
          Loading devices…
        </p>
      ) : (
        <ul className="divide-y divide-line-soft rounded-[9px] border border-line bg-bg">
          {sorted.map((device) => {
            const current = device.deviceId === deviceId;
            return (
              <li
                key={device.deviceId}
                className={`device-row flex items-start justify-between gap-3 px-3 py-2.5 ${
                  current ? 'is-current' : ''
                }`}
                data-status={device.status}
              >
                <div className="min-w-0">
                  <p className="device-name truncate text-[13px] font-semibold text-ink">
                    {device.name}
                    {current ? (
                      <span className="ml-2 rounded-full bg-accent-soft px-2 py-0.5 text-[10.5px] font-semibold text-accent-text">
                        This device
                      </span>
                    ) : null}
                  </p>
                  <p className="device-last-seen mt-0.5 text-[11.5px] leading-relaxed text-ink-faint">
                    {lastSeen(device.lastSeenAt)}
                  </p>
                </div>
                <div className="flex shrink-0 items-center gap-2">
                  <span
                    className={`device-status text-[11px] font-semibold uppercase tracking-[0.06em] ${
                      device.status === 'certified'
                        ? 'text-accent-text'
                        : device.status === 'pending'
                          ? 'text-ink-muted'
                          : 'text-danger'
                    }`}
                  >
                    {STATUS_LABEL[device.status] ?? device.status}
                  </span>
                  {!current && device.status === 'certified' ? (
                    <Button
                      type="button"
                      variant="ghost"
                      size="sm"
                      className="device-revoke h-7 px-2 text-danger hover:bg-transparent hover:text-danger"
                      disabled={busyId === device.deviceId}
                      aria-label={`Stop using ${device.name}`}
                      onClick={() => revoke(device)}
                    >
                      {busyId === device.deviceId ? 'Stopping…' : 'Stop this device'}
                    </Button>
                  ) : null}
                  {!current && device.status === 'pending' ? (
                    <Button
                      type="button"
                      variant="ghost"
                      size="sm"
                      className="device-deny h-7 px-2 text-danger hover:bg-transparent hover:text-danger"
                      disabled={busyId === device.deviceId}
                      aria-label={`Deny ${device.name}`}
                      onClick={() => revoke(device)}
                    >
                      {busyId === device.deviceId ? 'Denying…' : 'Deny'}
                    </Button>
                  ) : null}
                </div>
              </li>
            );
          })}
        </ul>
      )}

      {error ? (
        <p className="text-[12.5px] text-danger" role="alert">
          {error}
        </p>
      ) : null}

      <div className="rounded-[9px] border border-line bg-bg p-3">
        <p className="text-[12.5px] leading-relaxed text-ink-faint">
          Sign in to Cipher on the new browser, then approve it here by entering the seven emoji
          it shows.
        </p>
        <Button
          type="button"
          variant="outline"
          size="sm"
          className="add-device mt-2.5 h-8 px-2.5 text-[12px]"
          onClick={() => setPairingOpen(true)}
        >
          <Plus size={13} aria-hidden="true" className="mr-1" />
          Add a device
        </Button>
      </div>

      <div className="rounded-[9px] border border-danger-soft p-3">
        <p className="inline-flex items-center gap-1.5 text-[12px] font-semibold text-danger">
          <ShieldAlert size={13} aria-hidden="true" />
          Reset identity
        </p>
        <p className="mt-1 text-[12.5px] leading-relaxed text-ink-faint">
          If a device is lost or believed compromised, resetting replaces your identity and device
          keys. Contacts must re-verify your safety number, and old messages stay only on the
          devices that already have them.
        </p>
        <Button
          type="button"
          variant="ghost"
          size="sm"
          className="reset-identity mt-2 h-8 px-2 text-danger hover:bg-transparent hover:text-danger"
          onClick={() => setResetOpen(true)}
        >
          Reset identity
        </Button>
      </div>

      {pairingOpen ? <PairingDialog onClose={() => setPairingOpen(false)} /> : null}
      {resetOpen ? (
        <ResetIdentityDialog
          onClose={() => {
            setResetOpen(false);
            load().catch(() => {});
          }}
        />
      ) : null}
    </div>
  );
}
