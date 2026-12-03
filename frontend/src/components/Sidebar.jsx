import { useEffect, useState } from 'react';
import { Lock, LogOut, Moon, Search, Settings, Sun, UserPlus, X } from 'lucide-react';
import Avatar from './Avatar.jsx';
import InviteDialog from './InviteDialog.jsx';
import { useAliases } from '../context/AliasContext.jsx';
import { useAuth } from '../context/AuthContext.jsx';
import { useChat } from '../context/ChatContext.jsx';

function timeLabel(value) {
  const date = new Date(value);
  const now = new Date();
  const sameDay =
    date.getFullYear() === now.getFullYear() &&
    date.getMonth() === now.getMonth() &&
    date.getDate() === now.getDate();
  if (sameDay) {
    return date.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
  }
  return date.toLocaleDateString([], { day: 'numeric', month: 'short' });
}

const iconButton =
  'inline-flex size-[30px] shrink-0 items-center justify-center rounded-[8px] text-ink-muted transition-colors hover:bg-surface-3 hover:text-ink';

export default function Sidebar({ onOpenSettings, isDark, onToggleTheme }) {
  const { user, logout } = useAuth();
  const { resolve } = useAliases();
  const { conversations, selectedPeerId, openPeer, refreshConversations } = useChat();
  const [query, setQuery] = useState('');
  const [inviteOpen, setInviteOpen] = useState(false);

  useEffect(() => {
    refreshConversations();
    const timer = setInterval(refreshConversations, 30_000);
    return () => clearInterval(timer);
  }, [refreshConversations]);

  const q = query.trim().toLowerCase();
  const rows = q
    ? conversations.filter((row) =>
        `${row.peerName || ''} ${resolve(row.peerId, '')}`.toLowerCase().includes(q)
      )
    : conversations;

  return (
    <aside
      className="sidebar flex h-full min-h-0 w-full shrink-0 flex-col gap-0 overflow-hidden border-0 bg-surface p-0 max-[861px]:[.shell.has-thread_&]:hidden min-[861px]:w-[320px] min-[861px]:rounded-[14px] min-[861px]:border"
      aria-label="Conversations"
    >
      <header className="flex items-center justify-between gap-3 px-5 pt-5 pb-4">
        <h1 className="wordmark font-serif text-[24px] font-semibold leading-[1.15] tracking-[-0.015em] text-ink">Cipher</h1>
        <span className="chip chip-e2ee inline-flex shrink-0 items-center gap-1.5 rounded-full border border-accent-line bg-accent-soft px-2.5 py-1 text-[11px] font-semibold leading-none text-accent-text">
          <Lock size={12} strokeWidth={1.75} aria-hidden="true" />
          E2EE Active
        </span>
      </header>

      <div className="mx-4 flex items-center gap-2.5 rounded-[14px] border border-line bg-surface-2 p-3">
        <Avatar name={user?.username} src={user?.avatar} size={36} />
        <div className="min-w-0 flex-1">
          <strong className="me-name block truncate text-[15px] font-bold leading-tight text-ink">
            {user?.username}
          </strong>
          <span className="me-fp mt-0.5 flex items-center gap-1 text-[11.5px] leading-tight text-ink-faint">
            <Lock size={11} strokeWidth={1.75} className="shrink-0" aria-hidden="true" />
            <span className="truncate">Key on this device</span>
          </span>
        </div>
        <div className="flex shrink-0 items-center gap-0.5">
          <button
            type="button"
            className={iconButton}
            title={isDark ? 'Light theme' : 'Dark theme'}
            aria-label={isDark ? 'Light theme' : 'Dark theme'}
            onClick={onToggleTheme}
          >
            {isDark ? (
              <Sun size={16} strokeWidth={1.75} aria-hidden="true" />
            ) : (
              <Moon size={16} strokeWidth={1.75} aria-hidden="true" />
            )}
          </button>
          <button
            type="button"
            className={iconButton}
            title="Settings"
            aria-label="Settings"
            onClick={onOpenSettings}
          >
            <Settings size={16} strokeWidth={1.75} aria-hidden="true" />
          </button>
          <button
            type="button"
            className={iconButton}
            title="Sign out"
            aria-label="Log out"
            onClick={logout}
          >
            <LogOut size={16} strokeWidth={1.75} aria-hidden="true" />
          </button>
        </div>
      </div>

      <div className="relative mx-4 mt-3">
        <Search
          size={15}
          strokeWidth={1.75}
          className="pointer-events-none absolute top-1/2 left-3 -translate-y-1/2 text-ink-muted"
          aria-hidden="true"
        />
        <input
          name="filter-conversations"
          type="search"
          placeholder="Filter conversations"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          aria-label="Filter conversations"
          className="h-10 w-full rounded-[9px] border border-line-control bg-bg py-0 pr-9 pl-9 text-[13.5px] text-ink placeholder:text-ink-faint focus-visible:border-brand focus-visible:shadow-none"
        />
        {query && (
          <button
            type="button"
            className="absolute top-1/2 right-1.5 inline-flex size-7 -translate-y-1/2 items-center justify-center rounded-full text-ink-muted transition-colors hover:bg-surface-2 hover:text-ink"
            aria-label="Clear filter"
            onClick={() => setQuery('')}
          >
            <X size={14} strokeWidth={1.75} aria-hidden="true" />
          </button>
        )}
      </div>

      <div className="mx-2 mt-3">
        <button
          type="button"
          data-testid="invite-button"
          onClick={() => setInviteOpen(true)}
          className="invite-entry flex w-full items-center gap-2.5 rounded-[8px] border border-line-soft bg-surface-2 px-3 py-2.5 text-left transition-colors hover:bg-surface-3"
        >
          <span className="flex size-8 shrink-0 items-center justify-center rounded-full bg-accent-soft text-accent-text">
            <UserPlus size={16} strokeWidth={1.75} aria-hidden="true" />
          </span>
          <span className="min-w-0 flex-1">
            <strong className="block truncate text-[13.5px] font-semibold leading-tight text-ink">
              Invite someone
            </strong>
            <span className="block truncate text-[11.5px] leading-tight text-ink-faint">
              Create a single-use link
            </span>
          </span>
        </button>
      </div>

      <nav className="conv-list mt-2 flex min-h-0 flex-1 flex-col gap-0.5 overflow-y-auto px-2 pb-2">
        <h2 className="px-2 pt-1 pb-1.5 text-[11px] font-[650] tracking-[0.09em] text-ink-muted uppercase">
          Conversations
        </h2>
        {q ? (
          rows.length === 0 ? (
            <p className="list-empty px-2 py-2 font-serif text-[14.5px] text-ink-muted">
              No conversations match “{query.trim()}”.
            </p>
          ) : null
        ) : conversations.length === 0 ? (
          <div className="list-empty px-2 py-2">
            <p className="font-serif text-[14.5px] leading-snug text-ink-muted">
              No conversations yet. Invite someone to start one.
            </p>
            <button
              type="button"
              onClick={() => setInviteOpen(true)}
              className="invite-cta mt-2 h-8 rounded-[9px] bg-brand px-3 text-[12px] font-semibold text-primary-foreground transition-colors hover:bg-brand/90"
            >
              Create an invite link
            </button>
          </div>
        ) : null}
        {rows.map((row) => {
          const active = selectedPeerId === row.peerId;
          const displayName = resolve(row.peerId, row.peerName);
          return (
            <button
              type="button"
              key={row.peerId}
              className={`conv-row relative flex h-[60px] w-full items-center gap-2.5 rounded-[8px] px-2.5 py-2 text-left transition-colors ${
                active ? 'is-active bg-accent-soft' : 'hover:bg-surface-2'
              }`}
              aria-current={active || undefined}
              onClick={() => openPeer(row.peerId)}
            >
              {active && <span className="rail absolute top-1/2 left-0 -translate-y-1/2" aria-hidden="true" />}
              <Avatar name={row.peerName} src={row.peerAvatar} size={34} />
              <span className="conv-meta min-w-0 flex-1">
                <span className="conv-top flex min-w-0 items-baseline justify-between gap-2">
                  <strong className="conv-name min-w-0 truncate text-[14px] font-medium text-ink">
                    {displayName}
                  </strong>
                  {row.lastAt && (
                    <time className="conv-time tabular shrink-0 text-[11.5px] text-ink-faint">
                      {timeLabel(row.lastAt)}
                    </time>
                  )}
                </span>
                <span className="conv-preview mt-0.5 flex items-center gap-1 text-[11.5px] text-ink-faint">
                  <Lock size={11} strokeWidth={1.75} className="shrink-0" aria-hidden="true" />
                  <span className="truncate">
                    {displayName === row.peerName ? 'Sealed' : row.peerName}
                  </span>
                </span>
              </span>
              {row.unread > 0 && (
                <span
                  className="badge tabular ml-auto inline-flex h-5 min-w-5 shrink-0 items-center justify-center rounded-full bg-accent-soft px-1.5 text-[11px] font-semibold text-accent-text"
                  aria-label={`${row.unread} unread`}
                >
                  {row.unread}
                </span>
              )}
            </button>
          );
        })}
      </nav>

      <InviteDialog open={inviteOpen} onOpenChange={setInviteOpen} />
    </aside>
  );
}
