import { useCallback, useEffect, useRef, useState } from 'react';
import { XIcon } from 'lucide-react';
import { Button } from './ui/button.jsx';
import { api } from '../lib/api.js';
import { EMOJI } from '../lib/pairing.js';
import { useAuth } from '../context/AuthContext.jsx';

function EmojiCode({ code, label }) {
  return (
    <p className="pairing-code font-serif text-[28px] leading-[1.3]" aria-label={label}>
      {code.map((emoji, index) => (
        <span key={index} aria-hidden="true">
          {emoji}
        </span>
      ))}
    </p>
  );
}

export default function PairingDialog({ onClose }) {
  const {
    startPairing,
    getApproverCode,
    certifyDevice,
    sendIdentityBundle,
    pairingDelivered,
    closePairing
  } = useAuth();
  const [devices, setDevices] = useState([]);
  const [loading, setLoading] = useState(true);
  const [selected, setSelected] = useState('');
  const [pairId, setPairId] = useState('');
  const [code, setCode] = useState(null);
  const [entry, setEntry] = useState(Array(7).fill(''));
  const [phase, setPhase] = useState('idle');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const pairingRef = useRef({ pairId: '', deviceId: '' });

  useEffect(() => {
    let active = true;
    api
      .devices()
      .then((data) => {
        if (!active) return;
        const pending = (data.devices || []).filter((d) => d.status === 'pending');
        setDevices(pending);
        setSelected(pending[0]?.deviceId || '');
      })
      .catch((err) => {
        if (active) setError(err.message);
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, []);

  useEffect(() => () => closePairing(), [closePairing]);

  // Wait for the new device to join, then derive the same code locally.
  useEffect(() => {
    if (phase !== 'started' || !pairingRef.current.deviceId) return undefined;
    let cancelled = false;
    let timer = null;

    async function tick() {
      try {
        const result = await getApproverCode(pairingRef.current.deviceId);
        if (cancelled) return;
        if (result?.stale) {
          setError('This pairing was replaced. Start again.');
          setPhase('idle');
          return;
        }
        if (result?.joined) setCode(result.code);
      } catch (err) {
        if (!cancelled) setError(err.message);
      }
      if (!cancelled) timer = setTimeout(tick, 2000);
    }

    tick();
    return () => {
      cancelled = true;
      clearTimeout(timer);
    };
  }, [phase, getApproverCode]);

  useEffect(() => {
    if (pairingDelivered?.pairId && pairingDelivered.pairId === pairingRef.current.pairId) {
      setPhase('done');
    }
  }, [pairingDelivered]);

  const begin = useCallback(async () => {
    if (!selected || busy) return;
    setBusy(true);
    setError('');
    setCode(null);
    setEntry(Array(7).fill(''));
    try {
      const result = await startPairing(selected);
      pairingRef.current = { pairId: result.pairId, deviceId: selected };
      setPairId(result.pairId);
      setPhase('started');
    } catch (err) {
      setError(err.message);
      setPhase('idle');
    } finally {
      setBusy(false);
    }
  }, [selected, busy, startPairing]);

  const approve = useCallback(async () => {
    if (busy) return;
    if (!code) {
      setError('Wait for the new device to show its code first.');
      return;
    }
    if (entry.some((value) => !value)) {
      setError('Select all seven emoji shown on the new device.');
      return;
    }
    if (entry.join('') !== code.join('')) {
      setError('The code does not match. Check the seven emoji on the new device and try again.');
      return;
    }

    setBusy(true);
    setError('');
    try {
      await certifyDevice({ newDeviceId: selected, pairId });
    } catch (err) {
      setError(err.message);
      setBusy(false);
      return;
    }
    setPhase('sent');
    try {
      await sendIdentityBundle({ newDeviceId: selected, pairId });
    } catch (err) {
      // The device is certified; resend is the only safe retry.
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }, [busy, code, entry, certifyDevice, selected, pairId, sendIdentityBundle]);

  const resend = useCallback(async () => {
    if (busy) return;
    setBusy(true);
    setError('');
    try {
      await sendIdentityBundle({ newDeviceId: selected, pairId });
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }, [busy, selected, pairId, sendIdentityBundle]);

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center px-4">
      <div className="absolute inset-0 bg-black/45" aria-hidden="true" onClick={onClose} />
      <section
        role="dialog"
        aria-modal="true"
        aria-labelledby="pairing-title"
        className="pairing-dialog relative z-10 w-full max-w-[480px] rounded-[14px] border border-line bg-surface px-6 py-6 shadow-card"
      >
        <div className="flex items-start justify-between gap-4">
          <div>
            <h2 id="pairing-title" className="font-serif text-[22px] font-semibold tracking-[-0.01em]">
              Add a device
            </h2>
            <p className="mt-1 text-[13px] leading-[1.5] text-ink-muted">
              Approve the new device by entering the seven emoji it shows.
            </p>
          </div>
          <Button type="button" variant="ghost" size="icon" aria-label="Close add-device dialog" onClick={onClose}>
            <XIcon />
          </Button>
        </div>

        {loading ? (
          <p className="mt-5 text-[13px] text-ink-muted" role="status">
            Looking for waiting devices…
          </p>
        ) : devices.length === 0 ? (
          <p className="mt-5 rounded-[9px] border border-line-soft bg-surface-raised px-4 py-3 text-[13px] leading-[1.5] text-ink-muted">
            No device is waiting. Sign in to Cipher on the new device first, then open this dialog
            again.
          </p>
        ) : (
          <>
            <label className="mt-5 block text-[12px] font-semibold text-ink-muted" htmlFor="pairing-device">
              Waiting device
            </label>
            <select
              id="pairing-device"
              name="pairing-device"
              className="mt-1 h-10 w-full rounded-[9px] border border-line-control bg-bg px-2 text-[13px] text-ink"
              value={selected}
              onChange={(event) => setSelected(event.target.value)}
              disabled={phase !== 'idle'}
            >
              {devices.map((device) => (
                <option key={device.deviceId} value={device.deviceId}>
                  {device.name}
                </option>
              ))}
            </select>

            {phase === 'idle' ? (
              <Button type="button" className="mt-4" onClick={begin} disabled={busy || !selected}>
                {busy ? 'Starting…' : 'Start pairing'}
              </Button>
            ) : null}

            {phase === 'started' && !code ? (
              <p className="mt-4 text-[13px] text-ink-muted" role="status">
                Waiting for the new device to join…
              </p>
            ) : null}

            {code ? (
              <div className="mt-4 rounded-[10px] border border-line-soft bg-surface-raised px-4 py-3">
                <p className="text-[11px] font-semibold tracking-[0.09em] text-ink-faint uppercase">
                  Code derived on this device
                </p>
                <EmojiCode code={code} label="Pairing code shown on this device" />
              </div>
            ) : null}

            {code && phase === 'started' ? (
              <div className="mt-4">
                <p className="text-[12px] font-semibold text-ink-muted">
                  Select the seven emoji shown on the new device
                </p>
                <div className="mt-2 flex gap-1.5">
                  {entry.map((value, index) => (
                    <select
                      key={index}
                      aria-label={`Code emoji ${index + 1}`}
                      className="h-10 min-w-0 flex-1 rounded-[8px] border border-line-control bg-bg text-center text-[17px]"
                      value={value}
                      onChange={(event) => {
                        const next = [...entry];
                        next[index] = event.target.value;
                        setEntry(next);
                      }}
                    >
                      <option value="">…</option>
                      {EMOJI.map((emoji) => (
                        <option key={emoji} value={emoji}>
                          {emoji}
                        </option>
                      ))}
                    </select>
                  ))}
                </div>
                <Button type="button" className="mt-4" onClick={approve} disabled={busy}>
                  Approve device
                </Button>
              </div>
            ) : null}
          </>
        )}

        {phase === 'sent' ? (
          <div className="mt-4">
            <p className="text-[13px] leading-[1.5] text-ink-muted" role="status">
              Approved. Waiting for the new device to confirm it received the keys…
            </p>
            <Button type="button" variant="outline" className="mt-3" onClick={resend} disabled={busy}>
              Send the keys again
            </Button>
          </div>
        ) : null}

        {phase === 'done' ? (
          <p className="mt-4 text-[13px] font-semibold text-ink" role="status">
            Device approved — the identity keys were delivered.
          </p>
        ) : null}

        {error ? (
          <p className="mt-4 text-[13px] leading-[1.5] text-danger" role="alert">
            {error}
          </p>
        ) : null}
      </section>
    </div>
  );
}
