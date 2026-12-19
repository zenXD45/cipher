import { useEffect, useRef, useState } from 'react';
import {
  Ban,
  Fingerprint,
  MoreHorizontal,
  Pencil,
  ShieldCheck,
  Timer,
  Trash2,
  UserMinus
} from 'lucide-react';
import Avatar from './Avatar.jsx';
import DisappearingDialog from './DisappearingDialog.jsx';
import Icon from './Icon.jsx';
import NicknameDialog from './NicknameDialog.jsx';
import { Button } from './ui/button.jsx';
import { Textarea } from './ui/textarea.jsx';
import { useAliases } from '../context/AliasContext.jsx';
import { useAuth } from '../context/AuthContext.jsx';
import { useChat } from '../context/ChatContext.jsx';
import SafetyNumberDialog from './SafetyNumberDialog.jsx';
import { api } from '../lib/api.js';
import { MAX_MESSAGE_CHARS } from '../lib/crypto.js';
import { disappearingLabel } from '../lib/disappearing.js';

const GROUP_WINDOW_MS = 5 * 60 * 1000;

const STATE_LABEL = {
  verified: 'verified device',
  'device-removed': 'device removed',
  'previous-identity': 'sent under a previous identity',
  'legacy-unauthenticated': 'legacy — not sender-authenticated',
  'legacy-device-verified': 'legacy, device-verified',
  quarantine: 'sender could not be verified'
};

const LOCKED_LABEL = {
  'different-device': 'encrypted for a different device',
  'missing-copy': 'encrypted for a different device',
  'omitted-device': 'this device was omitted',
  'no-key': 'encrypted for a different device',
  malformed: 'this message could not be read'
};

function timeLabel(value) {
  const date = new Date(value);
  const now = new Date();
  const sameDay =
    date.getFullYear() === now.getFullYear() &&
    date.getMonth() === now.getMonth() &&
    date.getDate() === now.getDate();
  if (sameDay) return date.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
  return date.toLocaleDateString([], { day: 'numeric', month: 'short' });
}

// Group consecutive messages from the same sender within five minutes.
function groupRuns(messages) {
  return messages.map((message, index) => {
    const prev = messages[index - 1];
    const next = messages[index + 1];
    const near = (other) =>
      other &&
      other.mine === message.mine &&
      Math.abs(new Date(message.createdAt) - new Date(other.createdAt)) < GROUP_WINDOW_MS;
    const follows = Boolean(near(prev));
    const continues = Boolean(near(next));
    return {
      message,
      follows,
      group: follows ? (continues ? 'mid' : 'last') : continues ? 'first' : 'last'
    };
  });
}

function MessageRow({ message, group, follows, index }) {
  const { readMessage, deleteMessage } = useChat();
  const { authEpoch, deviceState } = useAuth();
  const [dossierOpen, setDossierOpen] = useState(false);
  const [body, setBody] = useState(null);
  const [revealed, setRevealed] = useState(false);
  const deleted = Boolean(message.deleted);

  const v2 = message.payload?.v === 2;
  const myKeyCopy = v2
    ? message.payload?.keys?.find((key) => key.deviceId === deviceState?.deviceId)
    : null;
  const dossierKeyId = myKeyCopy?.keyId || message.keyId || '';

  useEffect(() => {
    let active = true;
    setBody(null);
    setRevealed(false);
    if (message.deleted) {
      return () => {
        active = false;
      };
    }
    readMessage(message).then((result) => {
      if (active) setBody(result);
    });
    return () => {
      active = false;
    };
  }, [message, readMessage, authEpoch, deviceState?.status, deviceState?.deviceList?.epoch]);

  async function handleDelete() {
    if (!window.confirm('Delete this message for both of you? This cannot be undone.')) return;
    await deleteMessage(message.id);
  }

  const quarantined = body?.state === 'quarantine';
  const text = body?.text ?? null;
  const showText = Boolean(text) && (!quarantined || revealed);
  const lockedText = body?.locked ? LOCKED_LABEL[body.locked] ?? 'this message could not be read' : null;
  const stateLabel = showText ? STATE_LABEL[body?.state] : null;

  const bubbleClass = [
    'message-bubble relative max-w-[86%] min-[861px]:max-w-[min(72%,540px)] rounded-[14px] border px-[14px] py-[11px] shadow-none animate-bubble-in [animation-delay:calc(var(--i,0)*var(--stagger))]',
    message.mine
      ? 'is-mine self-end border-accent-line bg-accent-soft text-ink [animation-duration:160ms]'
      : 'is-theirs self-start border-line bg-surface-2 text-ink',
    group === 'last' ? (message.mine ? 'rounded-br-[4px]' : 'rounded-bl-[4px]') : '',
    index === 0 ? 'mt-0' : follows ? 'mt-2' : 'mt-[18px]'
  ]
    .filter(Boolean)
    .join(' ');

  return (
    <article
      className={`${bubbleClass}${deleted ? ' message-tombstone' : ''}`}
      data-group={group}
      data-deleted={deleted ? 'true' : undefined}
      data-authenticity={deleted ? 'deleted' : body?.state ?? (body?.locked ? 'locked' : 'pending')}
      aria-label={message.mine ? 'You' : 'Them'}
      style={index < 4 ? { '--i': index } : undefined}
    >
      {deleted ? (
        <div className="bubble-text whitespace-pre-wrap break-words font-serif text-[16.5px] italic leading-[1.55] text-ink-faint">
          Message deleted
        </div>
      ) : null}
      {!deleted && showText ? (
        <div className="bubble-text whitespace-pre-wrap break-words font-serif text-[16.5px] leading-[1.55]">
          {text}
        </div>
      ) : null}
      {!deleted && !showText && !quarantined ? (
        <div className="bubble-text whitespace-pre-wrap break-words font-serif text-[16.5px] leading-[1.55]">
          {lockedText ?? 'decrypting…'}
        </div>
      ) : null}
      {!deleted && quarantined && !revealed ? (
        <div className="message-quarantine">
          <p className="text-[13px] leading-[1.45] text-ink-muted">
            This message cannot be attributed to a device this browser trusts.
          </p>
          <button
            type="button"
            className="quarantine-reveal mt-2 text-[12.5px] font-semibold text-danger underline underline-offset-[3px]"
            onClick={() => setRevealed(true)}
          >
            sender could not be verified — show anyway
          </button>
        </div>
      ) : null}
      {!deleted && stateLabel ? (
        <p
          className={`message-state mt-1.5 inline-flex items-center gap-1 text-[11.5px] ${
            body.state === 'verified' ? 'text-accent-text' : 'text-ink-faint'
          }`}
          data-state={body.state}
        >
          {body.state === 'verified' ? <ShieldCheck size={11} aria-hidden="true" /> : null}
          {stateLabel}
        </p>
      ) : null}
      <footer className="bubble-meta mt-[6px] flex flex-nowrap items-center gap-2 whitespace-nowrap text-[11.5px] leading-[1.3] text-ink-faint tabular">
        <time className="message-time" dateTime={new Date(message.createdAt).toISOString()}>
          {timeLabel(message.createdAt)}
        </time>
        {!deleted && showText ? (
          <span className="inline-flex items-center text-accent-text" title="Decrypted in browser">
            <Icon name="lock" size={11} strokeWidth={2} />
            <span className="sr-only">Decrypted in browser</span>
          </span>
        ) : null}
        {!deleted && message.mine ? (
          <span
            className={`read-receipt w-[44px] text-right ${message.read ? 'is-read font-semibold text-accent-text' : ''}`}
            data-read={message.read ? 'true' : 'false'}
          >
            {message.read ? '✓ read' : '✓ sent'}
          </span>
        ) : null}
        {!deleted ? (
          <>
            <button
              type="button"
              className="message-delete ml-auto inline-flex h-6 w-6 items-center justify-center rounded-[6px] text-ink-faint transition-colors hover:bg-surface-3 hover:text-danger focus-visible:ring-1 focus-visible:ring-brand"
              aria-label="Delete message"
              title="Delete for both"
              onClick={handleDelete}
            >
              <Trash2 size={12} aria-hidden="true" />
            </button>
            <button
              type="button"
              className="dossier-toggle inline-flex h-6 w-6 items-center justify-center rounded-[6px] text-ink-faint transition-colors hover:bg-surface-3 hover:text-ink focus-visible:ring-1 focus-visible:ring-brand"
              aria-expanded={dossierOpen}
              title="cipher dossier"
              onClick={() => setDossierOpen((v) => !v)}
            >
              <Fingerprint size={13} aria-hidden="true" />
              <span className="sr-only">cipher dossier</span>
            </button>
          </>
        ) : null}
      </footer>
      {!deleted && dossierOpen ? (
        <dl className="cipher-dossier mt-2.5 grid gap-1.5 rounded-[9px] border border-line-soft bg-bg p-3 text-[12px] leading-[1.5]">
          <div>
            <dt className="shrink-0 whitespace-nowrap font-semibold text-ink-faint">Copy</dt>
            <dd className="min-w-0 text-right text-ink-muted">{message.mine ? 'forSender' : 'forRecipient'}</dd>
          </div>
          <div>
            <dt className="shrink-0 whitespace-nowrap font-semibold text-ink-faint">Algorithm</dt>
            <dd className="min-w-0 text-right text-ink-muted">{message.payload?.forSender?.alg || 'AES-GCM'}</dd>
          </div>
          <div>
            <dt className="shrink-0 whitespace-nowrap font-semibold text-ink-faint">Content key</dt>
            <dd className="min-w-0 text-right text-ink-muted">
              wrapped with RSA-OAEP ·{' '}
              <span className="font-mono text-[11.5px] tracking-[0.02em]">
                key id {dossierKeyId ? `${dossierKeyId.slice(0, 12)}…` : 'none'}
              </span>
            </dd>
          </div>
          <div>
            <dt className="shrink-0 whitespace-nowrap font-semibold text-ink-faint">Authenticity</dt>
            <dd className="min-w-0 text-right text-ink-muted">
              {STATE_LABEL[body?.state] ??
                (message.nonce ? 'sender-bound (AAD)' : 'legacy — not sender-bound')}
            </dd>
          </div>
          <div>
            <dt className="shrink-0 whitespace-nowrap font-semibold text-ink-faint">Storage</dt>
            <dd className="min-w-0 text-right text-ink-muted">
              {v2 ? (
                <>
                  {message.payload?.keys?.length ?? 0} device copies ·{' '}
                  {message.payload?.ct?.length} bytes
                </>
              ) : (
                <>
                  {message.payload?.forSender?.ct?.length} bytes for you ·{' '}
                  {message.payload?.forRecipient?.ct?.length} bytes for them
                </>
              )}
            </dd>
          </div>
        </dl>
      ) : null}
    </article>
  );
}

export default function ChatWindow() {
  const { resolve, setAlias, clearAlias } = useAliases();
  const {
    peer,
    messages,
    hasOlder,
    typingPeerId,
    busy,
    sendError,
    loadError,
    keyWarning,
    peerNotice,
    peerVerified,
    legacyVerified,
    disappearAfter,
    setDisappearAfter,
    closePeer,
    loadOlder,
    send,
    emitTyping,
    markVerified,
    acceptPeerIdentity,
    refreshConversations
  } = useChat();

  const [text, setText] = useState('');
  const [nicknameOpen, setNicknameOpen] = useState(false);
  const [verifyOpen, setVerifyOpen] = useState(false);
  const [disappearingOpen, setDisappearingOpen] = useState(false);
  const [menuOpen, setMenuOpen] = useState(false);
  const [acting, setActing] = useState(false);
  const [actionError, setActionError] = useState(null);
  const listRef = useRef(null);
  const typingTimer = useRef(null);

  const isPeerTyping = peer && typingPeerId === peer.id;

  useEffect(() => {
    const node = listRef.current;
    if (node) node.scrollTop = node.scrollHeight;
  }, [messages.length, peer?.id]);

  async function actOnPeer(kind) {
    if (!peer || acting) return;
    const confirmText =
      kind === 'block'
        ? `Block ${peer.username}? They will not be able to message you, and this conversation will be hidden.`
        : `Remove ${peer.username}? The conversation and its history will be hidden until a new invite is accepted.`;
    if (!window.confirm(confirmText)) return;
    setActing(true);
    setActionError(null);
    try {
      if (kind === 'block') await api.blockUser(peer.id);
      else await api.removeConnection(peer.id);
      closePeer();
      await refreshConversations();
    } catch (err) {
      setActionError(err.message);
    } finally {
      setActing(false);
    }
  }

  async function handleSend(event) {
    event.preventDefault();
    const trimmed = text.trim();
    if (!trimmed || busy) return;
    const ok = await send(trimmed);
    if (ok) setText('');
  }

  function handleChange(value) {
    setText(value);
    if (!peer) return;
    emitTyping(peer.id, true);
    clearTimeout(typingTimer.current);
    typingTimer.current = setTimeout(() => emitTyping(peer.id, false), 1200);
  }

  if (!peer) {
    return (
      <section
        className="chat-window chat-empty flex h-full w-full min-w-0 flex-col rounded-none bg-transparent shadow-none"
        aria-label="Conversation"
      >
        <div className="grain relative isolate flex flex-1 flex-col items-center justify-center gap-3 px-8 text-center">
          <span
            className="flex h-16 w-16 items-center justify-center rounded-full border border-line-strong text-brand"
            aria-hidden="true"
          >
            <Icon name="lock" size={26} strokeWidth={1.6} />
          </span>
          <h2 className="text-[22px] leading-[1.25] tracking-[-0.01em] text-ink">Choose a conversation</h2>
          <p className="max-w-[380px] font-sans text-[14px] leading-relaxed text-ink-muted">
            Invite someone to start a private conversation, or choose one from the list.
          </p>
        </div>
      </section>
    );
  }

  const count = text.length;
  const runs = groupRuns(messages);
  const displayName = resolve(peer.id, peer.username);
  const hasAlias = displayName !== peer.username;

  return (
    <section
      className="chat-window flex h-full w-full min-w-0 flex-col overflow-hidden rounded-none bg-transparent shadow-none"
      aria-label={`Conversation with ${peer.username}`}
    >
      <header className="chat-header flex h-[52px] shrink-0 items-center gap-2.5 border-b border-line px-4 py-0 min-[861px]:h-[60px] min-[861px]:px-5">
        <button
          type="button"
          className="icon-btn back-btn inline-flex h-8 w-8 items-center justify-center rounded-[8px] text-ink-muted hover:bg-surface-2 hover:text-ink min-[861px]:hidden"
          aria-label="Back to conversations"
          onClick={closePeer}
        >
          <Icon name="back" size={18} />
        </button>
        <Avatar name={peer.username} src={peer.avatar} size={28} />
        <div className="chat-title min-w-0 flex-1">
          <h2 className="truncate text-[17px] leading-[1.25] tracking-[-0.01em] text-ink">{displayName}</h2>
          <p className="chat-subtitle truncate text-[11.5px] leading-[1.3] text-ink-muted">
            {isPeerTyping ? (
              <span className="typing-hint font-semibold text-accent-text">{displayName} is typing…</span>
            ) : (
              <>
                {hasAlias ? (
                  <span className="chat-peer">{peer.username} · </span>
                ) : (
                  <span className="hidden sm:inline">direct message · </span>
                )}
                decrypted in this browser
                {disappearAfter > 0 ? (
                  <span className="disappearing-indicator">
                    {' '}
                    · disappears after {disappearingLabel(disappearAfter)}
                  </span>
                ) : null}
              </>
            )}
          </p>
        </div>
        <div className="ml-auto flex shrink-0 items-center gap-1 max-[861px]:hidden">
          <button
            type="button"
            className={`disappearing-btn icon-btn inline-flex h-8 w-8 shrink-0 items-center justify-center rounded-[8px] transition-colors hover:bg-surface-2 hover:text-ink ${
              disappearAfter > 0 ? 'text-accent-text' : 'text-ink-muted'
            }`}
            aria-label="Disappearing messages"
            title={`Disappearing messages: ${disappearingLabel(disappearAfter)}`}
            onClick={() => setDisappearingOpen(true)}
          >
            <Timer size={15} strokeWidth={1.75} aria-hidden="true" />
          </button>
          <button
            type="button"
            className="nickname-btn icon-btn inline-flex h-8 w-8 shrink-0 items-center justify-center rounded-[8px] text-ink-muted transition-colors hover:bg-surface-2 hover:text-ink"
            aria-label={hasAlias ? 'Edit nickname' : 'Set nickname'}
            title={hasAlias ? 'Edit nickname' : 'Set nickname'}
            onClick={() => setNicknameOpen(true)}
          >
            <Pencil size={15} strokeWidth={1.75} aria-hidden="true" />
          </button>
          <span className="chip chip-e2ee inline-flex shrink-0 items-center gap-1.5 rounded-full bg-accent-soft px-2.5 py-1 text-[10.5px] font-semibold tracking-[0.02em] text-accent-text">
            <Icon name="lock" size={11} strokeWidth={2} />
            E2EE Active
          </span>
          <Button
            type="button"
            variant="ghost"
            size="sm"
            className="chat-verify h-7 shrink-0 rounded-full px-2 text-[11px] font-semibold text-accent-text hover:bg-accent-soft hover:text-accent-text"
            aria-label="Verify encryption key"
            onClick={() => setVerifyOpen(true)}
          >
            {peerVerified ? 'Verified' : 'Verify'}
          </Button>
          <Button
            type="button"
            variant="ghost"
            size="icon"
            aria-label="Block user"
            title="Block"
            disabled={acting}
            onClick={() => actOnPeer('block')}
            className="h-8 w-8 shrink-0 text-ink-muted hover:bg-surface-2 hover:text-danger"
          >
            <Ban size={16} aria-hidden="true" />
          </Button>
          <Button
            type="button"
            variant="ghost"
            size="icon"
            aria-label="Remove connection"
            title="Remove connection"
            disabled={acting}
            onClick={() => actOnPeer('remove')}
            className="h-8 w-8 shrink-0 text-ink-muted hover:bg-surface-2 hover:text-danger"
          >
            <UserMinus size={16} aria-hidden="true" />
          </Button>
        </div>

        {/* One control instead of four on a phone: the same actions live in a sheet. */}
        <div className="relative ml-auto shrink-0 min-[861px]:hidden">
          <button
            type="button"
            className="icon-btn inline-flex h-8 w-8 items-center justify-center rounded-[8px] text-ink-muted hover:bg-surface-2 hover:text-ink"
            aria-label="Conversation actions"
            aria-expanded={menuOpen}
            aria-haspopup="menu"
            onClick={() => setMenuOpen((open) => !open)}
          >
            <MoreHorizontal size={18} strokeWidth={1.75} aria-hidden="true" />
          </button>
          {menuOpen ? (
            <>
              <button
                type="button"
                aria-label="Close conversation actions"
                tabIndex={-1}
                className="fixed inset-0 z-40 cursor-default bg-transparent"
                onClick={() => setMenuOpen(false)}
              />
              <div
                role="menu"
                aria-label="Conversation actions"
                className="absolute top-[calc(100%+6px)] right-0 z-50 w-52 overflow-hidden rounded-[10px] border border-line bg-surface-raised py-1 shadow-modal"
              >
                <button
                  type="button"
                  role="menuitem"
                  className="flex w-full items-center gap-2.5 px-3 py-2.5 text-left text-[13.5px] text-ink hover:bg-surface-2"
                  onClick={() => {
                    setMenuOpen(false);
                    setNicknameOpen(true);
                  }}
                >
                  <Pencil size={15} strokeWidth={1.75} aria-hidden="true" />
                  {hasAlias ? 'Edit nickname' : 'Set nickname'}
                </button>
                <button
                  type="button"
                  role="menuitem"
                  className="flex w-full items-center gap-2.5 px-3 py-2.5 text-left text-[13.5px] text-accent-text hover:bg-surface-2"
                  onClick={() => {
                    setMenuOpen(false);
                    setVerifyOpen(true);
                  }}
                >
                  <ShieldCheck size={15} strokeWidth={1.75} aria-hidden="true" />
                  {peerVerified ? 'Verified key' : 'Verify key'}
                </button>
                <button
                  type="button"
                  role="menuitem"
                  className="flex w-full items-center gap-2.5 px-3 py-2.5 text-left text-[13.5px] text-ink hover:bg-surface-2"
                  onClick={() => {
                    setMenuOpen(false);
                    setDisappearingOpen(true);
                  }}
                >
                  <Timer size={15} strokeWidth={1.75} aria-hidden="true" />
                  Disappearing messages
                </button>
                <button
                  type="button"
                  role="menuitem"
                  disabled={acting}
                  className="flex w-full items-center gap-2.5 px-3 py-2.5 text-left text-[13.5px] text-ink hover:bg-surface-2 disabled:opacity-50"
                  onClick={() => {
                    setMenuOpen(false);
                    actOnPeer('block');
                  }}
                >
                  <Ban size={15} strokeWidth={1.75} aria-hidden="true" />
                  Block
                </button>
                <button
                  type="button"
                  role="menuitem"
                  disabled={acting}
                  className="flex w-full items-center gap-2.5 px-3 py-2.5 text-left text-[13.5px] text-danger hover:bg-surface-2 disabled:opacity-50"
                  onClick={() => {
                    setMenuOpen(false);
                    actOnPeer('remove');
                  }}
                >
                  <UserMinus size={15} strokeWidth={1.75} aria-hidden="true" />
                  Remove connection
                </button>
              </div>
            </>
          ) : null}
        </div>
      </header>

      <div className="chat-body relative flex min-h-0 flex-1 flex-col">
        {actionError ? (
          <p className="inline-error bg-danger-soft px-5 py-2 text-[13px] text-danger" role="alert">
            {actionError}
          </p>
        ) : null}
        {loadError ? (
          <p className="inline-error bg-danger-soft px-5 py-2 text-[13px] text-danger" role="alert">
            {loadError}
          </p>
        ) : null}
        <div
          className="message-list mx-auto flex h-auto min-h-0 w-full max-w-[760px] flex-1 flex-col gap-0 overflow-y-auto px-5 py-5"
          ref={listRef}
        >
          {messages.length === 0 && !busy ? (
            <div className="thread-empty grain m-auto flex max-w-[380px] flex-col items-center gap-3 px-6 text-center">
              <span
                className="flex h-16 w-16 items-center justify-center rounded-full border border-line-strong text-brand"
                aria-hidden="true"
              >
                <Icon name="lock" size={24} strokeWidth={1.6} />
              </span>
              <p className="font-serif text-[17px] leading-[1.45] text-ink-muted">
                No messages yet. Say something — it will only ever exist encrypted.
              </p>
            </div>
          ) : null}
          {hasOlder ? (
            <button
              type="button"
              className="load-older mb-3 self-center rounded-[9px] px-3 py-1.5 text-[12.5px] font-semibold text-accent-text transition-colors hover:bg-accent-soft"
              onClick={loadOlder}
            >
              Load earlier messages
            </button>
          ) : null}
          {runs.map(({ message, group, follows }, index) => (
            <MessageRow
              key={message.id}
              message={message}
              group={group}
              follows={follows}
              index={index}
            />
          ))}
        </div>
      </div>

      {peerNotice ? (
        <p
          className="peer-notice mx-3 mb-1 rounded-[9px] border border-line-soft bg-surface-raised px-3 py-2 text-[12.5px] leading-snug text-ink-muted"
          role="status"
        >
          {peerNotice}
        </p>
      ) : null}

      {keyWarning ? (
        <div
          className="key-warning mx-3 mb-1 flex shrink-0 flex-col gap-2 rounded-[9px] border border-danger-soft bg-danger-soft px-3 py-2.5 text-[12.5px] leading-snug text-danger sm:flex-row sm:items-center"
          role="alert"
        >
          <p className="min-w-0 flex-1">
            <span className="font-semibold">Their security key changed.</span>{' '}
            Verify the new safety number before sending anything sensitive.
          </p>
          <Button
            type="button"
            variant="outline"
            size="sm"
            className="key-warning-verify h-7 shrink-0 self-start rounded-[7px] border-danger-soft bg-transparent px-2.5 text-[11.5px] font-semibold text-danger hover:bg-transparent hover:text-danger sm:self-auto"
            onClick={() => setVerifyOpen(true)}
          >
            Verify
          </Button>
          {keyWarning?.reason ? (
            <Button
              type="button"
              variant="outline"
              size="sm"
              className="key-warning-accept h-7 shrink-0 self-start rounded-[7px] border-danger-soft bg-transparent px-2.5 text-[11.5px] font-semibold text-danger hover:bg-transparent hover:text-danger sm:self-auto"
              onClick={() => acceptPeerIdentity()}
            >
              Accept the change
            </Button>
          ) : null}
        </div>
      ) : null}

      <form
        className="composer flex shrink-0 items-end gap-2.5 border-t border-line-soft px-3 pt-3 pb-[calc(0.75rem+env(safe-area-inset-bottom))]"
        onSubmit={handleSend}
      >
        <label className="composer-field relative flex min-w-0 flex-1 items-end rounded-[9px] border border-line-control bg-bg px-3 py-2 transition-[border-color,box-shadow] duration-[120ms] ease-out focus-within:border-brand focus-within:ring-1 focus-within:ring-brand">
          <span className="sr-only">Message</span>
          {/* Global :focus-visible is unlayered and would beat the utilities, so the field wrapper carries the focus ring. */}
          <Textarea
            name="message"
            rows={1}
            value={text}
            maxLength={MAX_MESSAGE_CHARS}
            placeholder="Message"
            aria-label="Message"
            style={{ outline: 'none' }}
            className="max-h-[140px] min-h-[24px] resize-none border-0 bg-transparent p-0 pr-12 text-[16px] leading-6 text-ink shadow-none placeholder:text-ink-faint focus-visible:border-transparent focus-visible:shadow-none focus-visible:ring-0 min-[861px]:text-[14.5px]"
            onKeyDown={(e) => {
              if (e.key === 'Enter' && !e.shiftKey) {
                e.preventDefault();
                handleSend(e);
              }
            }}
            onChange={(e) => handleChange(e.target.value)}
          />
          {count > 0 ? (
            <span className="char-count pointer-events-none absolute right-2.5 bottom-1.5 text-[11px] leading-none text-ink-faint tabular">
              {count}/{MAX_MESSAGE_CHARS}
            </span>
          ) : null}
        </label>
        <Button
          type="submit"
          size="icon"
          className="send-btn h-10 w-10 shrink-0 rounded-full border-0 bg-brand p-0 text-primary-foreground shadow-none hover:bg-[var(--accent-hover)] disabled:bg-transparent disabled:text-ink-faint disabled:opacity-100"
          disabled={busy || text.length === 0}
          aria-label="Send message"
        >
          {busy ? '…' : <Icon name="send" size={18} />}
        </Button>
      </form>
      {sendError ? (
        <p className="inline-error composer-error bg-danger-soft px-5 py-2 text-[13px] text-danger" role="alert">
          {sendError}
        </p>
      ) : null}
      {nicknameOpen ? (
        <NicknameDialog
          peer={peer}
          alias={hasAlias ? displayName : ''}
          onSet={(value) => setAlias(peer.id, value)}
          onClear={() => clearAlias(peer.id)}
          onClose={() => setNicknameOpen(false)}
        />
      ) : null}
      {verifyOpen ? (
        <SafetyNumberDialog
          peer={peer}
          verified={peerVerified}
          legacyVerified={legacyVerified}
          onVerify={markVerified}
          onClose={() => setVerifyOpen(false)}
        />
      ) : null}
      {disappearingOpen ? (
        <DisappearingDialog
          value={disappearAfter}
          onSave={setDisappearAfter}
          onClose={() => setDisappearingOpen(false)}
        />
      ) : null}
    </section>
  );
}
