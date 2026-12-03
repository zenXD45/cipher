import { useEffect, useRef, useState } from 'react';
import { Link2, XIcon } from 'lucide-react';
import { Dialog as DialogPrimitive } from 'radix-ui';
import {
  Dialog,
  DialogClose,
  DialogDescription,
  DialogOverlay,
  DialogPortal,
  DialogTitle
} from './ui/dialog.jsx';
import { Button } from './ui/button.jsx';
import { api } from '../lib/api.js';

function dateLabel(value) {
  return new Date(value).toLocaleDateString([], { day: 'numeric', month: 'short', year: 'numeric' });
}

const STATUS_LABELS = { active: 'Active', used: 'Used', expired: 'Expired', revoked: 'Revoked' };

const STATUS_CLASSES = {
  active: 'border-accent-line bg-accent-soft text-accent-text',
  used: 'border-line bg-surface-2 text-ink-muted',
  expired: 'border-line bg-surface-2 text-ink-faint',
  revoked: 'border-danger-soft bg-transparent text-danger'
};

function statusOf(invite) {
  if (STATUS_LABELS[invite.status]) return invite.status;
  if (invite.revokedAt) return 'revoked';
  if (invite.usedAt) return 'used';
  if (new Date(invite.expiresAt) <= new Date()) return 'expired';
  return 'active';
}

export default function InviteDialog({ open, onOpenChange }) {
  const [invites, setInvites] = useState([]);
  const [created, setCreated] = useState(null);
  const [creating, setCreating] = useState(false);
  const [revokingId, setRevokingId] = useState(null);
  const [error, setError] = useState('');
  const [copyStatus, setCopyStatus] = useState('');
  const createRef = useRef(null);
  const linkRef = useRef(null);

  useEffect(() => {
    if (!open) {
      setCreated(null);
      setCopyStatus('');
      setError('');
      return undefined;
    }
    let active = true;
    setInvites([]);
    setCreated(null);
    setCopyStatus('');
    setError('');
    (async () => {
      try {
        const data = await api.invites();
        if (active) setInvites(data.invites || []);
      } catch (err) {
        if (active) setError(err.message);
      }
    })();
    return () => {
      active = false;
    };
  }, [open]);

  function changeOpen(next) {
    if (!next) {
      setCreated(null);
      setCopyStatus('');
      setError('');
    }
    onOpenChange(next);
  }

  async function createInvite() {
    if (creating) return;
    setCreating(true);
    setError('');
    setCopyStatus('');
    try {
      const data = await api.createInvite();
      const invite = data.invite;
      setCreated(invite);
      setInvites((prev) => [
        {
          ...invite,
          status: 'active',
          createdAt: new Date().toISOString(),
          usedAt: null,
          revokedAt: null
        },
        ...prev
      ]);
    } catch (err) {
      setError(err.message);
    } finally {
      setCreating(false);
    }
  }

  async function revokeInvite(invite) {
    if (revokingId) return;
    if (!window.confirm('Revoke this invite link? It will stop working immediately.')) return;
    setRevokingId(invite.id);
    setError('');
    try {
      await api.revokeInvite(invite.id);
      setInvites((prev) =>
        prev.map((item) =>
          item.id === invite.id
            ? { ...item, status: 'revoked', revokedAt: new Date().toISOString() }
            : item
        )
      );
    } catch (err) {
      setError(err.message);
    } finally {
      setRevokingId(null);
    }
  }

  async function copyLink() {
    const value = `${window.location.origin}/invite/${created.token}`;
    try {
      if (!navigator.clipboard?.writeText) throw new Error('Clipboard unavailable');
      await navigator.clipboard.writeText(value);
      setCopyStatus('Link copied.');
    } catch {
      linkRef.current?.select();
      setCopyStatus("Couldn't copy automatically — select the link and copy it.");
    }
  }

  const link = created ? `${window.location.origin}/invite/${created.token}` : '';

  return (
    <Dialog open={open} onOpenChange={changeOpen}>
      <DialogPortal>
        <DialogOverlay className="bg-[rgb(48_40_22_/_0.32)]" />
        <DialogPrimitive.Content
          role="dialog"
          aria-labelledby="invite-title"
          aria-describedby="invite-description"
          onOpenAutoFocus={(event) => {
            event.preventDefault();
            createRef.current?.focus();
          }}
          className="fixed top-1/2 left-1/2 z-50 flex max-h-[calc(100dvh-32px)] w-[480px] max-w-[calc(100vw-32px)] -translate-x-1/2 -translate-y-1/2 flex-col overflow-hidden rounded-[14px] border border-line bg-surface-raised p-0 shadow-modal outline-none duration-100 data-open:animate-in data-open:fade-in-0 data-open:zoom-in-95 data-closed:animate-out data-closed:fade-out-0 data-closed:zoom-out-95"
        >
          <header className="flex shrink-0 items-start justify-between gap-3 border-b border-line-soft px-6 py-4">
            <div className="min-w-0">
              <DialogTitle
                id="invite-title"
                className="font-serif text-[22px] font-semibold leading-[1.25] tracking-[-0.01em] text-ink"
              >
                Invite someone
              </DialogTitle>
              <DialogDescription
                id="invite-description"
                className="mt-1 text-[13px] leading-relaxed text-ink-muted"
              >
                Share a single-use link. Whoever opens it can start one private conversation with
                you.
              </DialogDescription>
            </div>
            <DialogClose asChild>
              <Button
                type="button"
                variant="ghost"
                size="icon"
                aria-label="Close invite dialog"
                className="size-8 shrink-0 text-ink-muted hover:text-ink"
              >
                <XIcon className="size-[18px]" />
              </Button>
            </DialogClose>
          </header>

          <div className="min-h-0 flex-1 space-y-5 overflow-y-auto px-6 py-5">
            {error ? (
              <p className="invite-error text-[12.5px] text-danger" role="alert">
                {error}
              </p>
            ) : null}

            {created ? (
              <section className="space-y-3">
                <div className="flex items-center gap-2">
                  <input
                    ref={linkRef}
                    name="invite-link"
                    type="text"
                    readOnly
                    value={link}
                    aria-label="Invite link"
                    onFocus={(event) => event.target.select()}
                    className="h-10 min-w-0 flex-1 rounded-[9px] border border-line-control bg-bg px-3 font-mono text-[12px] text-ink"
                  />
                  <Button
                    type="button"
                    onClick={copyLink}
                    className="invite-copy h-10 shrink-0 rounded-[9px] bg-brand px-3.5 text-primary-foreground hover:bg-brand/90"
                  >
                    Copy
                  </Button>
                </div>
                <p className="invite-copy-status text-[12px] text-ink-muted" aria-live="polite">
                  {copyStatus}
                </p>
                <p className="invite-expiry inline-flex items-center gap-1.5 rounded-full border border-accent-line bg-accent-soft px-2.5 py-1 text-[11px] font-semibold leading-none text-accent-text">
                  <Link2 size={12} aria-hidden="true" />
                  Single use · expires {dateLabel(created.expiresAt)}
                </p>
                <p className="invite-warning text-[12.5px] leading-relaxed text-ink-muted">
                  Anyone with this link can start a conversation with you. Send it to one person,
                  not a group.
                </p>
                <p className="text-[12.5px] leading-relaxed text-ink-faint">
                  This is the only time the link is shown. If you close this, create a new one.
                </p>
              </section>
            ) : (
              <section className="space-y-3">
                <p className="invite-intro text-[13px] leading-relaxed text-ink-muted">
                  The link works once and expires in 7 days.
                </p>
                <Button
                  ref={createRef}
                  type="button"
                  onClick={createInvite}
                  disabled={creating}
                  className="invite-create h-10 rounded-[9px] bg-brand px-4 text-primary-foreground hover:bg-brand/90"
                >
                  {creating ? 'Creating…' : 'Create invite link'}
                </Button>
              </section>
            )}

            <section className="space-y-2">
              <h3 className="border-b border-line-soft pb-2 font-sans text-[11px] font-[650] uppercase tracking-[0.09em] text-ink-muted">
                Invite history
              </h3>
              {invites.length ? (
                <ul className="invite-list divide-y divide-line-soft">
                  {invites.map((invite) => {
                    const status = statusOf(invite);
                    return (
                      <li
                        key={invite.id}
                        className="invite-row flex items-start justify-between gap-3 py-2.5"
                      >
                        <div className="min-w-0 space-y-1">
                          <span
                            className={`invite-status inline-flex rounded-full border px-2 py-0.5 text-[10.5px] font-semibold leading-none ${STATUS_CLASSES[status]}`}
                          >
                            {STATUS_LABELS[status]}
                          </span>
                          <p className="invite-created text-[12px] leading-snug text-ink-muted">
                            Created {dateLabel(invite.createdAt)}
                          </p>
                          <p className="invite-expires text-[12px] leading-snug text-ink-faint">
                            Expires {dateLabel(invite.expiresAt)}
                          </p>
                        </div>
                        {status === 'active' ? (
                          <button
                            type="button"
                            onClick={() => revokeInvite(invite)}
                            disabled={revokingId === invite.id}
                            aria-label={`Revoke invite from ${dateLabel(invite.createdAt)}`}
                            className="invite-revoke h-8 shrink-0 rounded-[9px] px-2.5 text-[12.5px] font-semibold text-danger transition-colors hover:bg-danger-soft disabled:opacity-50"
                          >
                            {revokingId === invite.id ? 'Revoking…' : 'Revoke'}
                          </button>
                        ) : null}
                      </li>
                    );
                  })}
                </ul>
              ) : (
                <p className="invite-empty py-2 text-[12.5px] text-ink-faint">No invites yet.</p>
              )}
              <p className="text-[12px] leading-relaxed text-ink-faint">
                Only active links can be revoked. If a link was forwarded or posted publicly, revoke
                it here.
              </p>
            </section>
          </div>

          <footer className="flex shrink-0 items-center justify-end border-t border-line-soft bg-surface-raised px-6 py-3.5">
            <Button
              type="button"
              variant="ghost"
              onClick={() => changeOpen(false)}
              className="invite-done h-9 rounded-[9px] px-3 text-ink-muted hover:text-ink"
            >
              Done
            </Button>
          </footer>
        </DialogPrimitive.Content>
      </DialogPortal>
    </Dialog>
  );
}
