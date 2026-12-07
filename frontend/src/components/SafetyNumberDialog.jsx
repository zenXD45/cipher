import { useEffect, useState } from 'react';
import { XIcon } from 'lucide-react';
import { Dialog as DialogPrimitive } from 'radix-ui';
import {
  Dialog,
  DialogClose,
  DialogOverlay,
  DialogPortal,
  DialogTitle
} from './ui/dialog.jsx';
import { Button } from './ui/button.jsx';
import { useAuth } from '../context/AuthContext.jsx';
import { fingerprint } from '../lib/crypto.js';
import { safetyNumber } from '../lib/safetyNumber.js';

function groupedFingerprint(value) {
  return value ? value.match(/.{1,8}/g).join(' ') : '…';
}

export default function SafetyNumberDialog({ peer, verified, legacyVerified, onVerify, onClose }) {
  const { identityKeys, identityPublic } = useAuth();
  const [ownFingerprint, setOwnFingerprint] = useState('');
  const [number, setNumber] = useState('');
  const peerFingerprint = peer?.identity?.masterFingerprint || '';

  useEffect(() => {
    let active = true;
    const spki =
      identityKeys?.master?.publicKey ?? identityPublic?.master?.publicKey;
    if (!spki) return undefined;
    fingerprint(spki).then((value) => {
      if (active) setOwnFingerprint(value);
    });
    return () => {
      active = false;
    };
  }, [identityKeys?.master?.publicKey, identityPublic?.master?.publicKey]);

  useEffect(() => {
    let active = true;
    setNumber('');
    if (ownFingerprint && peerFingerprint) {
      safetyNumber(ownFingerprint, peerFingerprint).then((value) => {
        if (active) setNumber(value);
      });
    }
    return () => {
      active = false;
    };
  }, [ownFingerprint, peerFingerprint]);

  return (
    <Dialog
      open
      onOpenChange={(open) => {
        if (!open) onClose();
      }}
    >
      <DialogPortal>
        <DialogOverlay className="bg-[rgb(48_40_22_/_0.32)]" />
        <DialogPrimitive.Content
          role="dialog"
          aria-labelledby="safety-title"
          aria-describedby={undefined}
          className="safety-dialog fixed top-1/2 left-1/2 z-50 flex w-[480px] max-w-[calc(100vw-32px)] max-h-[min(760px,calc(100dvh-32px))] -translate-x-1/2 -translate-y-1/2 flex-col overflow-hidden rounded-[10px] border border-line bg-surface-raised p-0 shadow-modal outline-none duration-100 data-open:animate-in data-open:fade-in-0 data-open:zoom-in-95 data-closed:animate-out data-closed:fade-out-0 data-closed:zoom-out-95"
        >
          <header className="flex shrink-0 items-center justify-between border-b border-line-soft px-6 py-4">
            <DialogTitle
              id="safety-title"
              className="font-serif text-[22px] font-semibold leading-[1.25] tracking-[-0.01em] text-ink"
            >
              Safety number
            </DialogTitle>
            <DialogClose asChild>
              <Button
                type="button"
                variant="ghost"
                size="icon"
                aria-label="Close"
                className="size-8 shrink-0 text-ink-muted hover:text-ink"
              >
                <XIcon className="size-[18px]" />
              </Button>
            </DialogClose>
          </header>

          <div className="min-h-0 flex-1 space-y-5 overflow-y-auto px-6 py-5">
            <p className="text-[13px] leading-relaxed text-ink-muted">
              Compare this number with {peer.username} in person or over another trusted
              channel. It is derived from both account identities, so adding or removing a device
              does not change it. If it matches, no one is intercepting this conversation.
            </p>

            <div className="rounded-[9px] border border-line bg-bg p-4 text-center">
              <p
                className="safety-number font-mono text-[15px] font-semibold leading-[1.9] tracking-[0.08em] tabular-nums text-ink"
                aria-label="Safety number"
              >
                {number || (peerFingerprint ? 'Computing…' : 'Not available yet')}
              </p>
            </div>

            {!peerFingerprint ? (
              <p className="text-[12.5px] leading-relaxed text-ink-faint" role="status">
                {peer.username} has not set up an account identity yet. Verify once they upgrade
                to the current version.
              </p>
            ) : null}

            <div className="space-y-3">
              <div>
                <p className="text-[11px] font-[650] uppercase tracking-[0.09em] text-ink-faint">
                  Your account identity
                </p>
                <p className="safety-fingerprint mt-1 break-all font-mono text-[11.5px] leading-[1.7] tracking-[0.04em] text-ink-muted">
                  {groupedFingerprint(ownFingerprint)}
                </p>
              </div>
              <div>
                <p className="text-[11px] font-[650] uppercase tracking-[0.09em] text-ink-faint">
                  {peer.username}&rsquo;s account identity
                </p>
                <p className="safety-fingerprint mt-1 break-all font-mono text-[11.5px] leading-[1.7] tracking-[0.04em] text-ink-muted">
                  {groupedFingerprint(peerFingerprint)}
                </p>
              </div>
            </div>

            {legacyVerified ? (
              <p
                className="legacy-verification rounded-[9px] border border-line-soft px-3 py-2 text-[12.5px] leading-relaxed text-ink-muted"
                role="note"
              >
                You verified this device before the upgrade. That verification does not carry
                over — compare and confirm the safety number above to verify {peer.username}
                &rsquo;s account identity.
              </p>
            ) : null}

            {verified ? (
              <p
                className="verified-chip rounded-[9px] border border-accent-line bg-transparent px-3 py-2 text-[12.5px] text-accent-text"
                role="status"
              >
                Verified on this device.
              </p>
            ) : null}
          </div>

          <footer className="flex shrink-0 flex-wrap items-center justify-end gap-2 border-t border-line-soft bg-surface-raised px-6 py-3.5">
            <DialogClose asChild>
              <Button
                type="button"
                variant="ghost"
                className="h-9 rounded-[9px] px-3 text-ink-muted hover:text-ink"
              >
                Close
              </Button>
            </DialogClose>
            <Button
              type="button"
              onClick={onVerify}
              disabled={!number || verified}
              className="safety-verify h-9 rounded-[9px] bg-brand px-4 text-primary-foreground hover:bg-brand/90"
            >
              Mark as verified
            </Button>
          </footer>
        </DialogPrimitive.Content>
      </DialogPortal>
    </Dialog>
  );
}
