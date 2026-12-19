import { useEffect, useState } from 'react';
import Avatar from './Avatar.jsx';
import { useAliases } from '../context/AliasContext.jsx';
import { useAuth } from '../context/AuthContext.jsx';
import { useChat } from '../context/ChatContext.jsx';
import { api } from '../lib/api.js';
import { TRUST_LABELS, contactTrustStatus } from '../lib/contactTrust.js';
import {
  INVITE_STATUS_CLASSES,
  INVITE_STATUS_LABELS,
  inviteDateLabel,
  inviteStatusOf
} from '../lib/invites.js';

function readPin(userId, peerId) {
  try {
    const raw = localStorage.getItem(`cipher:peer-pin:${userId}:${peerId}`);
    return raw ? JSON.parse(raw) : null;
  } catch {
    return null;
  }
}

function readSlot(key) {
  try {
    return localStorage.getItem(key);
  } catch {
    return null;
  }
}

function Badge({ className, children }) {
  return (
    <span
      className={`inline-flex shrink-0 rounded-full border px-2 py-0.5 text-[10.5px] font-semibold leading-none ${className}`}
    >
      {children}
    </span>
  );
}

export default function SecurityOverview() {
  const { user } = useAuth();
  const { conversations } = useChat();
  const { resolve } = useAliases();
  const [verifications, setVerifications] = useState([]);
  const [invites, setInvites] = useState([]);
  const [loading, setLoading] = useState(true);
  const [trustError, setTrustError] = useState('');
  const [inviteError, setInviteError] = useState('');

  useEffect(() => {
    if (!user?.id) return undefined;
    let active = true;
    Promise.allSettled([api.verifications(), api.invites()]).then(([trustResult, inviteResult]) => {
      if (!active) return;
      if (trustResult.status === 'fulfilled') {
        setVerifications(trustResult.value.verifications ?? []);
      } else {
        setTrustError('Verification status could not be refreshed.');
      }
      if (inviteResult.status === 'fulfilled') {
        setInvites(inviteResult.value.invites ?? []);
      } else {
        setInviteError('Invite history could not be loaded.');
      }
      setLoading(false);
    });
    return () => {
      active = false;
    };
  }, [user?.id]);

  if (!user?.id) return null;

  const verificationByPeer = new Map(
    verifications.map((row) => [String(row.peerId), row.peerMasterFingerprint])
  );
  const contacts = conversations.map((row) => {
    const pin = readPin(user.id, row.peerId);
    const status = contactTrustStatus({
      pin,
      localVerifiedFingerprint: readSlot(`cipher:verified-msk:${user.id}:${row.peerId}`),
      legacyVerification: readSlot(`cipher:verified:${user.id}:${row.peerId}`),
      verificationFingerprint: verificationByPeer.get(String(row.peerId)) ?? null
    });
    return { ...row, status };
  });
  const verifiedCount = contacts.filter((contact) => contact.status === 'verified').length;

  return (
    <div className="security-overview space-y-5">
      <div className="rounded-[9px] border border-line bg-bg p-3">
        <p className="security-summary text-[12.5px] leading-relaxed text-ink-muted">
          {contacts.length
            ? `${verifiedCount} of ${contacts.length} ${contacts.length === 1 ? 'contact' : 'contacts'} verified on this device. Verified means you compared safety numbers with them.`
            : 'No contacts yet. Verified contacts appear here after you compare safety numbers.'}
        </p>
      </div>

      <section className="space-y-2">
        <h4 className="font-sans text-[11px] font-[650] uppercase tracking-[0.09em] text-ink-muted">
          Contacts
        </h4>
        {contacts.length ? (
          <ul className="security-contacts divide-y divide-line-soft rounded-[9px] border border-line bg-bg">
            {contacts.map((contact) => {
              const displayName = resolve(contact.peerId, contact.peerName);
              const verified = contact.status === 'verified';
              return (
                <li
                  key={contact.peerId}
                  className="security-contact flex items-center justify-between gap-3 px-3 py-2"
                >
                  <span className="flex min-w-0 items-center gap-2">
                    <Avatar name={displayName} src={contact.peerAvatar} size={26} />
                    <span className="truncate text-[13px] text-ink">{displayName}</span>
                  </span>
                  <Badge
                    className={
                      verified
                        ? 'security-contact-status border-accent-line bg-accent-soft text-accent-text'
                        : 'security-contact-status border-line bg-surface-2 text-ink-muted'
                    }
                  >
                    {TRUST_LABELS[contact.status]}
                  </Badge>
                </li>
              );
            })}
          </ul>
        ) : (
          <p className="text-[12.5px] leading-relaxed text-ink-faint">
            No connected contacts yet.
          </p>
        )}
        {trustError ? (
          <p className="text-[12.5px] text-danger" role="alert">
            {trustError}
          </p>
        ) : null}
      </section>

      <section className="space-y-2">
        <h4 className="font-sans text-[11px] font-[650] uppercase tracking-[0.09em] text-ink-muted">
          Invites
        </h4>
        {loading ? (
          <p role="status" className="text-[12.5px] text-ink-faint">
            Loading invite history…
          </p>
        ) : invites.length ? (
          <ul className="security-invites divide-y divide-line-soft rounded-[9px] border border-line bg-bg">
            {invites.map((invite) => {
              const status = inviteStatusOf(invite);
              return (
                <li
                  key={invite.id}
                  className="security-invite flex items-center justify-between gap-3 px-3 py-2"
                >
                  <span className="security-invite-created text-[12px] leading-snug text-ink-muted">
                    Created {inviteDateLabel(invite.createdAt)}
                  </span>
                  <Badge
                    className={`security-invite-status ${INVITE_STATUS_CLASSES[status]}`}
                  >
                    {INVITE_STATUS_LABELS[status]}
                  </Badge>
                </li>
              );
            })}
          </ul>
        ) : (
          <p className="text-[12.5px] leading-relaxed text-ink-faint">No invites yet.</p>
        )}
        {inviteError ? (
          <p className="text-[12.5px] text-danger" role="alert">
            {inviteError}
          </p>
        ) : null}
        <p className="text-[12px] leading-relaxed text-ink-faint">
          Invite links expire after 7 days and are removed automatically. Revoke active links from
          the invite dialog.
        </p>
      </section>
    </div>
  );
}
