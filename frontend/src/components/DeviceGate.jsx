import { useCallback, useEffect, useRef, useState } from 'react';
import Icon from './Icon.jsx';
import { Button } from './ui/button.jsx';
import { useAuth } from '../context/AuthContext.jsx';

// Fallback only: the socket signals a pairing start, so this is a last resort
// for a lost connection. Ten minutes keeps the fallback far below the server's
// 20 fetches/hour pairing cap even for a gate left open all day.
const FALLBACK_MS = 600000;

// Shown on a brand-new browser until an approved device transfers the identity
// keys. The seven emoji are derived from the ECDH secret; the same code appears
// on the approving device, and the approver must select it to proceed.
export default function DeviceGate({ onRequestReset }) {
  const {
    deviceId,
    deviceStatus,
    getPairing,
    joinPairing,
    logout,
    pairingError,
    pairingSignal,
    openPairingSocket
  } = useAuth();
  const [code, setCode] = useState(null);
  const [phase, setPhase] = useState('waiting');
  const [error, setError] = useState('');
  const [attempt, setAttempt] = useState(0);
  const joinedPair = useRef(null);
  const syncRef = useRef(null);

  const sync = useCallback(async () => {
    if (!deviceId) return;
    const pairing = await getPairing(deviceId);
    if (!pairing) {
      joinedPair.current = null;
      setCode(null);
      setPhase('waiting');
      return;
    }
    if (pairing.pairId === joinedPair.current) return;
    setPhase('joining');
    const joined = await joinPairing(deviceId);
    joinedPair.current = joined.pairId;
    setCode(joined.code);
    setPhase('joined');
  }, [deviceId, getPairing, joinPairing]);

  syncRef.current = sync;

  // Fetch once on mount (after the relay connects, so an event cannot be
  // missed during the handshake), then wait for the server's signal.
  useEffect(() => {
    if (!deviceId || deviceStatus === 'certified') return undefined;
    let cancelled = false;
    let timer = null;

    async function run() {
      try {
        await syncRef.current?.();
        if (!cancelled) setError('');
      } catch (err) {
        if (!cancelled) setError(err.message || 'Could not finish pairing');
      }
    }

    openPairingSocket()
      .catch(() => {})
      .then(() => {
        if (!cancelled) run();
      });
    timer = setInterval(run, FALLBACK_MS);
    return () => {
      cancelled = true;
      clearInterval(timer);
    };
  }, [deviceId, deviceStatus, openPairingSocket, attempt]);

  useEffect(() => {
    if (pairingSignal?.kind !== 'started') return;
    syncRef.current?.().catch((err) => setError(err.message || 'Could not finish pairing'));
  }, [pairingSignal]);

  return (
    <main className="grain flex min-h-[100dvh] items-center justify-center bg-bg px-5 py-12 text-ink">
      <section
        className="device-gate w-full max-w-[440px] rounded-[14px] border border-line bg-surface px-6 py-8 shadow-card"
        aria-labelledby="device-gate-title"
      >
        <span
          className="flex h-10 w-10 items-center justify-center rounded-[14px] bg-brand text-primary-foreground"
          aria-hidden="true"
        >
          <Icon name="lock" size={20} />
        </span>

        <h1
          id="device-gate-title"
          className="mt-5 font-serif text-[26px] leading-[1.15] font-semibold tracking-[-0.02em]"
        >
          This device needs approval
        </h1>
        <p className="mt-2 text-[14px] leading-[1.55] text-ink-muted">
          Open Cipher on a device you already use, choose <strong>Add a device</strong>, and
          compare the seven emoji below.
        </p>

        <div className="mt-6 rounded-[10px] border border-line-soft bg-surface-raised px-4 py-4">
          {code ? (
            <>
              <p className="text-[11px] font-semibold tracking-[0.09em] text-ink-faint uppercase">
                Your pairing code
              </p>
              <p
                className="pairing-code mt-2 font-serif text-[30px] leading-[1.3]"
                aria-label={`Pairing code: ${code.join(' ')}`}
              >
                {code.map((emoji, index) => (
                  <span key={index}>{emoji}</span>
                ))}
              </p>
              <p className="mt-2 text-[13px] leading-[1.5] text-ink-muted" role="status">
                Enter this code on the approving device. It only matches if both devices agree.
              </p>
            </>
          ) : (
            <p className="text-[13px] leading-[1.5] text-ink-muted" role="status">
              {phase === 'joining'
                ? 'Joining the pairing…'
                : 'Waiting for an approved device to start pairing…'}
            </p>
          )}
        </div>

        {error || pairingError ? (
          <p className="mt-4 text-[13px] leading-[1.5] text-danger" role="alert">
            {error || pairingError}
          </p>
        ) : null}

        <div className="mt-6 flex flex-wrap items-center gap-3">
          <Button type="button" variant="outline" onClick={() => setAttempt((n) => n + 1)}>
            Try again
          </Button>
          <Button type="button" variant="ghost" onClick={logout}>
            Sign out
          </Button>
        </div>

        <p className="mt-6 border-t border-line-soft pt-4 text-[12.5px] leading-[1.55] text-ink-faint">
          {onRequestReset ? (
            <button
              type="button"
              className="font-semibold text-ink-muted underline underline-offset-2"
              onClick={onRequestReset}
            >
              Lost every approved device? Reset this account&apos;s identity
            </button>
          ) : (
            'Lost every approved device? Identity reset is available from the sign-in screen.'
          )}
        </p>
      </section>
    </main>
  );
}
