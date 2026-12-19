export const INVITE_STATUS_LABELS = {
  active: 'Active',
  used: 'Used',
  expired: 'Expired',
  revoked: 'Revoked'
};

export const INVITE_STATUS_CLASSES = {
  active: 'border-accent-line bg-accent-soft text-accent-text',
  used: 'border-line bg-surface-2 text-ink-muted',
  expired: 'border-line bg-surface-2 text-ink-faint',
  revoked: 'border-danger-soft bg-transparent text-danger'
};

export function inviteStatusOf(invite) {
  if (INVITE_STATUS_LABELS[invite.status]) return invite.status;
  if (invite.revokedAt) return 'revoked';
  if (invite.usedAt) return 'used';
  if (new Date(invite.expiresAt) <= new Date()) return 'expired';
  return 'active';
}

export function inviteDateLabel(value) {
  return new Date(value).toLocaleDateString([], { day: 'numeric', month: 'short', year: 'numeric' });
}
