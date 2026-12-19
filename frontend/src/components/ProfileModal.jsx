import { useCallback, useEffect, useRef, useState } from 'react';
import { Bell, XIcon } from 'lucide-react';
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
import DevicesPanel from './DevicesPanel.jsx';
import SecurityOverview from './SecurityOverview.jsx';
import { useAuth } from '../context/AuthContext.jsx';
import { useChat } from '../context/ChatContext.jsx';
import { useTheme } from '../lib/theme.js';
import { api, setToken } from '../lib/api.js';
import { requestGoogleCredential } from '../lib/google.js';
import {
  PUSH_BLOCKED,
  PUSH_DISABLED,
  PUSH_UNSUPPORTED,
  currentPushSubscription,
  disablePush,
  enablePush,
  pushFailureGuidance,
  pushSupported
} from '../lib/push.js';

const SECTIONS = [
  { id: 'account', label: 'Account' },
  { id: 'appearance', label: 'Appearance' },
  { id: 'privacy', label: 'Privacy' },
  { id: 'notifications', label: 'Notifications' },
  { id: 'overview', label: 'Security overview' },
  { id: 'devices', label: 'Devices' },
  { id: 'security', label: 'Security' },
  { id: 'blocked', label: 'Blocked people' },
  { id: 'delete', label: 'Delete account' }
];

function Group({ id, title, children }) {
  return (
    <section id={`settings-${id}`} data-section={id} className="space-y-3.5">
      <h3 className="border-b border-line-soft pb-2 font-sans text-[11px] font-[650] uppercase tracking-[0.09em] text-ink-muted">
        {title}
      </h3>
      {children}
    </section>
  );
}

const railItem = (active) =>
  `w-full shrink-0 rounded-[8px] px-2.5 py-2 text-left text-[13px] transition-colors max-[859px]:w-auto max-[859px]:whitespace-nowrap ${
    active
      ? 'bg-accent-soft font-semibold text-accent-text'
      : 'text-ink-muted hover:bg-surface-2 hover:text-ink'
  }`;

function FieldLabel({ children }) {
  return <span className="text-[12px] font-semibold text-ink-muted">{children}</span>;
}

const inputClass = 'h-11 rounded-[9px] border-line-control bg-bg text-ink dark:bg-bg';

export default function ProfileModal({ onClose }) {
  const { user, updateSelf, logout, deviceState } = useAuth();
  const { refreshConversations } = useChat();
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

  const { theme, toggle: toggleTheme } = useTheme();
  const [section, setSection] = useState('account');
  const scrollRef = useRef(null);

  // One offset for both directions: the height of the sticky strip on a phone,
  // a small inset on desktop. Otherwise the label and the content disagree.
  const railOffset = useCallback(() => {
    const root = scrollRef.current;
    const nav = [...(root?.querySelectorAll('nav') ?? [])].find((el) => el.offsetParent !== null);
    return (nav ? nav.getBoundingClientRect().height : 0) + 24;
  }, []);

  const trackSection = useCallback(() => {
    const root = scrollRef.current;
    if (!root) return;
    const line = root.getBoundingClientRect().top + railOffset();
    let current = 'account';
    root.querySelectorAll('[data-section]').forEach((node) => {
      if (node.getBoundingClientRect().top <= line) current = node.dataset.section;
    });
    setSection(current);
  }, [railOffset]);

  function goToSection(id) {
    const root = scrollRef.current;
    const node = root?.querySelector(`#settings-${id}`);
    if (!root || !node) return;
    const reduce = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    const top =
      node.getBoundingClientRect().top -
      root.getBoundingClientRect().top +
      root.scrollTop -
      railOffset();
    root.scrollTo({ top, behavior: reduce ? 'auto' : 'smooth' });
  }

  // Keep the active chip in the strip while the page scrolls on a phone.
  // Horizontal only: scrollIntoView also moved the page and fought the section scroll.
  useEffect(() => {
    const root = scrollRef.current;
    const nav = [...(root?.querySelectorAll('nav') ?? [])].find((el) => el.offsetParent !== null);
    const chip = nav?.querySelector('button[aria-current="true"]');
    if (!nav || !chip) return;
    const navRect = nav.getBoundingClientRect();
    const chipRect = chip.getBoundingClientRect();
    if (chipRect.left < navRect.left + 8 || chipRect.right > navRect.right - 8) {
      nav.scrollLeft += chipRect.left - navRect.left - 12;
    }
  }, [section]);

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
    } catch (pushError) {
      setPushHint(pushFailureGuidance(pushError));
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
      const body = { confirmUsername: user?.username };
      if (user?.google) {
        const { nonce } = await api.reauthChallenge();
        body.googleCredential = await requestGoogleCredential(nonce);
      } else {
        body.password = deletePassword;
      }
      await api.deleteAccount(body);
      logout();
      window.location.reload();
    } catch (err) {
      setError(err.message);
      setDeleteBusy(false);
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
          className="fixed inset-0 z-50 m-auto flex h-[100dvh] w-full flex-col overflow-hidden border-0 bg-surface-raised p-0 shadow-modal outline-none duration-100 data-open:animate-in data-open:fade-in-0 data-open:zoom-in-95 data-closed:animate-out data-closed:fade-out-0 data-closed:zoom-out-95 min-[860px]:h-[min(820px,calc(100dvh-32px))] min-[860px]:w-[760px] min-[860px]:rounded-[10px] min-[860px]:border min-[860px]:border-line"
        >
          <header className="flex shrink-0 items-center justify-between border-b border-line-soft px-6 py-4 max-[859px]:pt-[calc(1rem+env(safe-area-inset-top))] max-[859px]:px-5">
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

          <div className="flex min-h-0 flex-1">
            <nav
              aria-label="Settings sections"
              className="hidden w-[186px] shrink-0 flex-col gap-0.5 border-r border-line-soft px-3 py-4 min-[860px]:flex"
            >
              {SECTIONS.map((item) => (
                <button
                  key={item.id}
                  type="button"
                  aria-current={section === item.id || undefined}
                  onClick={() => goToSection(item.id)}
                  className={railItem(section === item.id)}
                >
                  {item.label}
                </button>
              ))}
            </nav>

            <div className="flex min-h-0 min-w-0 flex-1 flex-col">
              {error || notice ? (
                <div className="shrink-0 space-y-2 border-b border-line-soft px-6 py-3 max-[859px]:px-5">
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
                </div>
              ) : null}

              <div
                ref={scrollRef}
                onScroll={trackSection}
                className="min-h-0 min-w-0 flex-1 overflow-y-auto overscroll-contain"
              >
                <nav
                  aria-label="Settings sections"
                  className="sticky top-0 z-10 flex min-w-0 gap-1 overflow-x-auto overscroll-contain border-b border-line-soft bg-surface-raised px-3 py-2 [mask-image:linear-gradient(to_right,#000_88%,transparent)] min-[860px]:hidden"
                >
                  {SECTIONS.map((item) => (
                    <button
                      key={item.id}
                      type="button"
                      aria-current={section === item.id || undefined}
                      onClick={() => goToSection(item.id)}
                      className={railItem(section === item.id)}
                    >
                      {item.label}
                    </button>
                  ))}
                </nav>

                <div className="space-y-7 px-6 py-5">

            <Group id="account" title="Account">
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

            <Group id="appearance" title="Appearance">
              <div className="space-y-2.5">
                <p className="text-[12.5px] leading-relaxed text-ink-faint">
                  Theme, stored in this browser only. It does not sync to your other devices.
                </p>
                <div role="radiogroup" aria-label="Theme" className="flex gap-2">
                  {[
                    { id: 'light', label: 'Light' },
                    { id: 'dark', label: 'Dark' }
                  ].map((option) => (
                    <button
                      key={option.id}
                      type="button"
                      role="radio"
                      aria-checked={theme === option.id}
                      onClick={() => {
                        if (theme !== option.id) toggleTheme();
                      }}
                      className={`h-9 rounded-[9px] border px-4 text-[13px] transition-colors ${
                        theme === option.id
                          ? 'border-brand bg-accent-soft font-semibold text-accent-text'
                          : 'border-line text-ink-muted hover:bg-surface-2 hover:text-ink'
                      }`}
                    >
                      {option.label}
                    </button>
                  ))}
                </div>
              </div>
            </Group>

            <Group id="privacy" title="Privacy">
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

            <Group id="overview" title="Security overview">
              <SecurityOverview />
            </Group>

            <Group id="devices" title="Devices">
              <DevicesPanel />
            </Group>

            <Group id="notifications" title="Notifications">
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

            <Group id="security" title="Security">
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
              <div className="mt-4 flex items-center justify-between gap-3 border-t border-line-soft pt-3">
                <p className="text-[12.5px] leading-relaxed text-ink-faint">
                  Signing out ends this session on this device. Your other devices stay signed in.
                </p>
                <Button
                  type="button"
                  variant="ghost"
                  aria-label="Log out"
                  onClick={logout}
                  className="h-8 shrink-0 px-2 text-ink-muted hover:bg-transparent hover:text-ink"
                >
                  Sign out
                </Button>
              </div>
            </Group>

            <Group id="blocked" title="Blocked people">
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

            <Group id="delete" title="Delete account">
              <div className="rounded-[14px] border border-danger-soft bg-transparent p-4">
                {user?.google ? (
                  <p className="text-[12.5px] leading-relaxed text-ink-faint">
                    This account signs in with Google. Deleting it asks you to sign in with
                    Google again first.
                  </p>
                ) : (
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
                )}
                <div className="mt-3 flex justify-end">
                  <Button
                    type="button"
                    variant="ghost"
                    onClick={deleteAccount}
                    disabled={deleteBusy}
                    className="h-8 px-2 text-danger hover:bg-transparent hover:text-danger"
                  >
                    {deleteBusy ? 'Deleting…' : 'Delete account'}
                  </Button>
                </div>
              </div>
            </Group>
                </div>
              </div>
            </div>
          </div>

          <footer className="flex shrink-0 flex-wrap items-center justify-end gap-2 border-t border-line-soft bg-surface-raised px-6 py-3.5 max-[859px]:pb-[calc(0.875rem+env(safe-area-inset-bottom))]">
            <Button
              type="button"
              variant="ghost"
              onClick={() => onCloseRef.current()}
              className="h-9 rounded-[9px] px-3 text-ink-muted hover:text-ink max-[520px]:w-full"
            >
              Close
            </Button>
            {section === 'account' ? (
              <Button
                type="submit"
                form="profile-form"
                disabled={busy}
                className="h-9 rounded-[9px] bg-brand px-4 text-primary-foreground hover:bg-brand/90 max-[520px]:w-full"
              >
                {busy ? 'Saving…' : 'Save changes'}
              </Button>
            ) : null}
          </footer>
        </DialogPrimitive.Content>
      </DialogPortal>
    </Dialog>
  );
}
