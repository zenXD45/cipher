import { useCallback, useEffect, useRef, useState } from 'react';
import { Bell, Lock, XIcon } from 'lucide-react';
import { Dialog as DialogPrimitive } from 'radix-ui';
import {
  Dialog,
  DialogClose,
  DialogOverlay,
  DialogPortal,
  DialogTitle,
} from './ui/dialog.jsx';
import { Button } from './ui/button.jsx';
import { Input } from './ui/input.jsx';
import { useAuth, useOwnFingerprint } from '../context/AuthContext.jsx';
import { useChat } from '../context/ChatContext.jsx';
import { api, setToken } from '../lib/api.js';
import * as keyStore from '../lib/keyStore.js';
import { generateKeyPair } from '../lib/crypto.js';
import {
  PUSH_BLOCKED,
  PUSH_DISABLED,
  PUSH_UNSUPPORTED,
  currentPushSubscription,
  disablePush,
  enablePush,
  pushSupported
} from '../lib/push.js';

function Group({ title, children }) {
  return (
    <section className="space-y-3.5">
      <h3 className="border-b border-line-soft pb-2 font-sans text-[11px] font-[650] uppercase tracking-[0.09em] text-ink-muted">
        {title}
      </h3>
      {children}
    </section>
  );
}

function FieldLabel({ children }) {
  return <span className="text-[12px] font-semibold text-ink-muted">{children}</span>;
}

const inputClass = 'h-11 rounded-[9px] border-line-control bg-bg text-ink dark:bg-bg';

export default function ProfileModal({ onClose }) {
  const { user, updateSelf, logout, deviceState } = useAuth();
  const { refreshConversations } = useChat();
  const ownFingerprint = useOwnFingerprint();
  const onCloseRef = useRef(onClose);
  useEffect(() => {
    onCloseRef.current = onClose;
  });

  const firstFieldRef = useRef(null);
  const [username, setUsername] = useState(user?.username || '');
  const [avatar, setAvatar] = useState(user?.avatar || '');
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [busy, setBusy] = useState(false);
  const [rotating, setRotating] = useState(false);
  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [passwordBusy, setPasswordBusy] = useState(false);
  const [deletePassword, setDeletePassword] = useState('');
  const [deleteBusy, setDeleteBusy] = useState(false);
  const [privacy, setPrivacy] = useState({ readReceipts: true, typingIndicators: true });
  const [savingPrivacy, setSavingPrivacy] = useState('');
  const [privacyStatus, setPrivacyStatus] = useState('');
  const [blocked, setBlocked] = useState([]);
  const [blockedLoading, setBlockedLoading] = useState(true);
  const [blockedError, setBlockedError] = useState('');
  const [unblockingId, setUnblockingId] = useState(null);
  const [pushOn, setPushOn] = useState(false);
  const [pushBusy, setPushBusy] = useState(false);
  const [pushHint, setPushHint] = useState(
    'Get a generic alert when a new sealed message arrives.'
  );

  useEffect(() => {
    setUsername(user?.username || '');
    setAvatar(user?.avatar || '');
    setPrivacy({
      readReceipts: user?.settings?.readReceipts !== false,
      typingIndicators: user?.settings?.typingIndicators !== false
    });
  }, [user]);

  const savePrivacy = useCallback(
    async (key, value) => {
      if (savingPrivacy) return;
      const previous = privacy;
      setPrivacy({ ...privacy, [key]: value });
      setSavingPrivacy(key);
      setPrivacyStatus('');
      setError('');
      setNotice('');
      try {
        const data = await api.updateSettings({ [key]: value });
        updateSelf({ settings: data.settings });
        setPrivacyStatus('Saved.');
      } catch (err) {
        setPrivacy(previous);
        setError(err.message);
      } finally {
        setSavingPrivacy('');
      }
    },
    [privacy, savingPrivacy, updateSelf]
  );

  useEffect(() => {
    let active = true;
    api
      .blockedUsers()
      .then((data) => {
        if (active) setBlocked(data.blocked || []);
      })
      .catch((err) => {
        if (active) setBlockedError(err.message);
      })
      .finally(() => {
        if (active) setBlockedLoading(false);
      });
    return () => {
      active = false;
    };
  }, []);

  async function unblockPerson(id) {
    if (unblockingId) return;
    setUnblockingId(id);
    setBlockedError('');
    try {
      await api.unblockUser(id);
      setBlocked((prev) => prev.filter((person) => person.id !== id));
      await refreshConversations();
    } catch (err) {
      setBlockedError(err.message);
    } finally {
      setUnblockingId(null);
    }
  }

  useEffect(() => {
    let alive = true;
    (async () => {
      if (!pushSupported()) {
        if (alive) setPushHint(PUSH_UNSUPPORTED);
        return;
      }
      try {
        const state = await api.pushPublicKey();
        if (!alive) return;
        if (!state?.enabled || !state.publicKey) {
          setPushHint(PUSH_DISABLED);
          return;
        }
        const subscription = await currentPushSubscription();
        if (!alive) return;
        if (subscription) {
          setPushOn(true);
          setPushHint('Notifications are on for this device.');
        } else if (Notification.permission === 'denied') {
          setPushHint(PUSH_BLOCKED);
        }
      } catch {
        if (alive) setPushHint('Notifications are unavailable right now.');
      }
    })();
    return () => {
      alive = false;
    };
  }, []);

  async function togglePush() {
    if (pushBusy) return;
    if (!pushSupported()) {
      setPushHint(PUSH_UNSUPPORTED);
      return;
    }
    setPushBusy(true);
    try {
      const result = pushOn ? await disablePush() : await enablePush(deviceState);
      setPushOn(pushOn ? false : Boolean(result.ok));
      setPushHint(result.guidance);
    } catch {
      setPushHint('Could not update notifications on this device.');
    } finally {
      setPushBusy(false);
    }
  }

  const save = useCallback(
    async (event) => {
      event.preventDefault();
      if (busy) return;
      setBusy(true);
      setError('');
      setNotice('');
      try {
        const data = await api.patchAccount({ username, avatar });
        updateSelf(data.user);
        setNotice('Saved. Changes apply across devices on the next sync.');
      } catch (err) {
        setError(err.message);
      } finally {
        setBusy(false);
      }
    },
    [busy, username, avatar, updateSelf]
  );

  const changePassword = useCallback(
    async (event) => {
      event.preventDefault();
      if (passwordBusy) return;
      setPasswordBusy(true);
      setError('');
      setNotice('');
      try {
        const data = await api.changePassword({ currentPassword, newPassword });
        setToken(data.token);
        setCurrentPassword('');
        setNewPassword('');
        setNotice('Password changed. Other devices have been signed out.');
      } catch (err) {
        setError(err.message);
      } finally {
        setPasswordBusy(false);
      }
    },
    [passwordBusy, currentPassword, newPassword]
  );

  async function deleteAccount() {
    if (deleteBusy) return;
    if (!window.confirm('Delete your account permanently? This cannot be undone.')) return;
    setDeleteBusy(true);
    setError('');
    setNotice('');
    try {
      await api.deleteAccount({ password: deletePassword, confirmUsername: user?.username });
      logout();
      window.location.reload();
    } catch (err) {
      setError(err.message);
      setDeleteBusy(false);
    }
  }

  async function rotateKey() {
    if (rotating || !user) return;
    setRotating(true);
    setError('');
    setNotice('');
    try {
      const keys = await generateKeyPair();
      await keyStore.setUserKey(user.id, keys);
      await api.storeKey(keys.publicKey);
      setNotice('Key rotated. New messages use the new key; older ones stay sealed.');
      window.location.reload();
    } catch (err) {
      setError(err.message);
      setRotating(false);
    }
  }

  return (
    <Dialog
      open
      onOpenChange={(open) => {
        if (!open) onCloseRef.current();
      }}
    >
      <DialogPortal>
        <DialogOverlay className="bg-[rgb(48_40_22_/_0.32)]" />
        <DialogPrimitive.Content
          role="dialog"
          aria-labelledby="profile-title"
          aria-describedby={undefined}
          onOpenAutoFocus={(event) => {
            event.preventDefault();
            firstFieldRef.current?.focus();
          }}
          className="fixed top-1/2 left-1/2 z-50 flex w-[520px] max-w-[calc(100vw-32px)] max-h-[min(820px,calc(100dvh-32px))] -translate-x-1/2 -translate-y-1/2 flex-col overflow-hidden rounded-[10px] border border-line bg-surface-raised p-0 shadow-modal outline-none duration-100 data-open:animate-in data-open:fade-in-0 data-open:zoom-in-95 data-closed:animate-out data-closed:fade-out-0 data-closed:zoom-out-95"
        >
          <header className="flex shrink-0 items-center justify-between border-b border-line-soft px-6 py-4">
            <DialogTitle
              id="profile-title"
              className="font-serif text-[22px] font-semibold leading-[1.25] tracking-[-0.01em] text-ink"
            >
              Settings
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

          <div className="min-h-0 flex-1 space-y-7 overflow-y-auto px-6 py-5">
            <p
              id="profile-error"
              className="auth-error text-[12.5px] text-danger empty:hidden"
              role="alert"
              aria-live="polite"
            >
              {error}
            </p>
            {notice ? (
              <p
                className="modal-notice rounded-[9px] border border-accent-line bg-transparent px-3 py-2 text-[12.5px] text-accent-text"
                role="status"
              >
                {notice}
              </p>
            ) : null}

            <Group title="Profile">
              <form id="profile-form" onSubmit={save} className="space-y-3">
                <label className="field grid gap-1.5">
                  <FieldLabel>Username</FieldLabel>
                  <Input
                    ref={firstFieldRef}
                    name="username"
                    autoCapitalize="none"
                    spellCheck="false"
                    value={username}
                    onChange={(e) => setUsername(e.target.value)}
                    className={inputClass}
                  />
                </label>

                <label className="field grid gap-1.5">
                  <FieldLabel>Avatar URL</FieldLabel>
                  <Input
                    name="avatar"
                    type="url"
                    placeholder="https://…  (optional)"
                    value={avatar}
                    onChange={(e) => setAvatar(e.target.value)}
                    className={inputClass}
                  />
                </label>
              </form>
            </Group>

            <Group title="Privacy">
              <div className="space-y-3">
                <label className="settings-row flex cursor-pointer items-start gap-3">
                  <input
                    type="checkbox"
                    name="readReceipts"
                    className="settings-toggle mt-0.5 size-4 shrink-0 accent-brand"
                    checked={privacy.readReceipts}
                    disabled={Boolean(savingPrivacy)}
                    onChange={(e) => savePrivacy('readReceipts', e.target.checked)}
                  />
                  <span className="min-w-0">
                    <strong className="block text-[13px] font-semibold text-ink">Read receipts</strong>
                    <span className="block text-[12.5px] leading-relaxed text-ink-faint">
                      Let people you message see when you have read their messages. Turning this off
                      also hides receipts for messages you already read.
                    </span>
                  </span>
                </label>
                <label className="settings-row flex cursor-pointer items-start gap-3">
                  <input
                    type="checkbox"
                    name="typingIndicators"
                    className="settings-toggle mt-0.5 size-4 shrink-0 accent-brand"
                    checked={privacy.typingIndicators}
                    disabled={Boolean(savingPrivacy)}
                    onChange={(e) => savePrivacy('typingIndicators', e.target.checked)}
                  />
                  <span className="min-w-0">
                    <strong className="block text-[13px] font-semibold text-ink">Typing indicators</strong>
                    <span className="block text-[12.5px] leading-relaxed text-ink-faint">
                      Let people you message see when you are typing.
                    </span>
                  </span>
                </label>
                <p className="settings-status text-[12px] text-ink-muted" aria-live="polite">
                  {savingPrivacy ? 'Saving…' : privacyStatus}
                </p>
              </div>
            </Group>

            <Group title="Encryption key">
              <div className="rounded-[9px] border border-line bg-bg p-3">
                <div className="flex items-center justify-between gap-3">
                  <span className="inline-flex items-center gap-1.5 text-[11.5px] font-medium text-ink-muted">
                    <Lock size={12} aria-hidden="true" />
                    Active key
                  </span>
                  <Button
                    type="button"
                    variant="ghost"
                    size="sm"
                    onClick={rotateKey}
                    disabled={rotating}
                    className="h-7 px-2 text-danger hover:bg-transparent hover:text-danger"
                  >
                    {rotating ? 'Rotating…' : 'Rotate key'}
                  </Button>
                </div>
                <p
                  className="key-fingerprint mt-2 break-all font-mono text-[13px] font-medium leading-[1.7] tracking-[0.05em] tabular-nums text-ink"
                  aria-label="Your key fingerprint"
                >
                  {ownFingerprint ? ownFingerprint.match(/.{1,8}/g).join(' ') : '…'}
                </p>
              </div>
              <p className="text-[12.5px] leading-relaxed text-ink-faint">
                This fingerprint identifies the public half of your key. Anyone messaging you
                seals against it; anyone reading your messages needs the private half, which never
                leaves this device.
              </p>
            </Group>

            <Group title="Notifications">
              <div className="rounded-[9px] border border-line bg-bg p-3">
                <div className="flex items-center justify-between gap-3">
                  <span className="inline-flex items-center gap-1.5 text-[11.5px] font-medium text-ink-muted">
                    <Bell size={12} aria-hidden="true" />
                    Notifications
                  </span>
                  <button
                    type="button"
                    role="switch"
                    aria-checked={pushOn}
                    aria-label="Notifications"
                    onClick={togglePush}
                    disabled={pushBusy}
                    className={`push-toggle inline-flex h-6 w-11 shrink-0 items-center rounded-full border border-transparent transition-colors outline-none focus-visible:ring-3 focus-visible:ring-ring/50 disabled:opacity-50 ${
                      pushOn ? 'bg-brand' : 'bg-line-strong'
                    }`}
                  >
                    <span
                      aria-hidden="true"
                      className={`size-5 rounded-full bg-surface-raised shadow-sm transition-transform ${
                        pushOn ? 'translate-x-[22px]' : 'translate-x-0.5'
                      }`}
                    />
                  </button>
                </div>
                <p
                  className="push-hint mt-2 text-[12.5px] leading-relaxed text-ink-faint"
                  role="status"
                >
                  {pushHint}
                </p>
              </div>
            </Group>

            <Group title="Password">
              <form id="password-form" onSubmit={changePassword}>
                <div className="grid grid-cols-1 gap-3 min-[480px]:grid-cols-2">
                  <label className="field grid gap-1.5">
                    <FieldLabel>Current password</FieldLabel>
                    <Input
                      name="currentPassword"
                      type="password"
                      autoComplete="current-password"
                      value={currentPassword}
                      onChange={(e) => setCurrentPassword(e.target.value)}
                      required
                      className={inputClass}
                    />
                  </label>
                  <label className="field grid gap-1.5">
                    <FieldLabel>New password</FieldLabel>
                    <Input
                      name="newPassword"
                      type="password"
                      autoComplete="new-password"
                      minLength={8}
                      maxLength={72}
                      value={newPassword}
                      onChange={(e) => setNewPassword(e.target.value)}
                      required
                      className={inputClass}
                    />
                  </label>
                </div>
                <div className="mt-3 flex justify-end">
                  <Button
                    type="submit"
                    disabled={passwordBusy}
                    className="h-9 rounded-[9px] bg-brand px-4 text-primary-foreground hover:bg-brand/90"
                  >
                    {passwordBusy ? 'Changing…' : 'Change password'}
                  </Button>
                </div>
              </form>
            </Group>

            <Group title="Blocked people">
              <div className="blocked-people">
                {blockedLoading ? (
                  <p role="status" className="text-[12.5px] text-ink-faint">
                    Loading blocked people…
                  </p>
                ) : blocked.length ? (
                  <ul className="divide-y divide-line-soft rounded-[9px] border border-line bg-bg">
                    {blocked.map((person) => (
                      <li
                        key={person.id}
                        className="blocked-person flex items-center justify-between gap-3 px-3 py-2"
                      >
                        <span className="min-w-0 truncate text-[13px] text-ink">{person.username}</span>
                        <Button
                          type="button"
                          variant="ghost"
                          size="sm"
                          disabled={unblockingId === person.id}
                          aria-label={`Unblock ${person.username}`}
                          onClick={() => unblockPerson(person.id)}
                          className="unblock-person h-7 shrink-0 px-2 text-accent-text hover:bg-accent-soft hover:text-accent-text"
                        >
                          {unblockingId === person.id ? 'Unblocking…' : 'Unblock'}
                        </Button>
                      </li>
                    ))}
                  </ul>
                ) : (
                  <p className="text-[12.5px] leading-relaxed text-ink-faint">
                    You haven&apos;t blocked anyone.
                  </p>
                )}
                {blockedError ? (
                  <p className="mt-2 text-[12.5px] text-danger" role="alert">
                    {blockedError}
                  </p>
                ) : null}
                <p className="mt-2 text-[12px] leading-relaxed text-ink-faint">
                  Unblocking restores the conversation and its history.
                </p>
              </div>
            </Group>

            <Group title="Danger zone">
              <div className="rounded-[14px] border border-danger-soft bg-transparent p-4">
                <label className="field grid gap-1.5">
                  <FieldLabel>Confirm with your password</FieldLabel>
                  <Input
                    name="deletePassword"
                    type="password"
                    autoComplete="current-password"
                    value={deletePassword}
                    onChange={(e) => setDeletePassword(e.target.value)}
                    className={inputClass}
                  />
                </label>
                <div className="mt-3 flex flex-wrap items-center justify-between gap-2">
                  <Button
                    type="button"
                    variant="ghost"
                    onClick={deleteAccount}
                    disabled={deleteBusy}
                    className="h-8 px-2 text-danger hover:bg-transparent hover:text-danger"
                  >
                    {deleteBusy ? 'Deleting…' : 'Delete account'}
                  </Button>
                  <Button
                    type="button"
                    variant="ghost"
                    onClick={logout}
                    className="h-8 px-2 text-ink-muted hover:bg-transparent hover:text-ink"
                  >
                    Log out
                  </Button>
                </div>
              </div>
            </Group>
          </div>

          <footer className="flex shrink-0 flex-wrap items-center justify-end gap-2 border-t border-line-soft bg-surface-raised px-6 py-3.5">
            <Button
              type="button"
              variant="ghost"
              onClick={() => onCloseRef.current()}
              className="h-9 rounded-[9px] px-3 text-ink-muted hover:text-ink max-[520px]:w-full"
            >
              Close
            </Button>
            <Button
              type="submit"
              form="profile-form"
              disabled={busy}
              className="h-9 rounded-[9px] bg-brand px-4 text-primary-foreground hover:bg-brand/90 max-[520px]:w-full"
            >
              {busy ? 'Saving…' : 'Save changes'}
            </Button>
          </footer>
        </DialogPrimitive.Content>
      </DialogPortal>
    </Dialog>
  );
}
