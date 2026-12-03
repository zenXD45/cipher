const STORAGE_PREFIX = 'cipher:aliases:';
export const MAX_ALIAS_CHARS = 40;

export function normalizeAlias(value) {
  return String(value ?? '')
    // eslint-disable-next-line no-control-regex -- stripping control characters is the point
    .replace(/[\u0000-\u001f\u007f-\u009f]/g, '')
    .trim()
    .slice(0, MAX_ALIAS_CHARS);
}

export function aliasStorageKey(userId) {
  return `${STORAGE_PREFIX}${userId}`;
}

// Tolerate malformed JSON and unavailable storage by falling back to no aliases.
export function getAliases(userId) {
  if (!userId) return {};
  try {
    const raw = window.localStorage.getItem(aliasStorageKey(userId));
    if (!raw) return {};
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return {};
    const aliases = {};
    for (const [peerId, value] of Object.entries(parsed)) {
      if (typeof value !== 'string') continue;
      const alias = normalizeAlias(value);
      if (alias) aliases[peerId] = alias;
    }
    return aliases;
  } catch {
    return {};
  }
}

function saveAliases(userId, aliases) {
  try {
    if (Object.keys(aliases).length) {
      window.localStorage.setItem(aliasStorageKey(userId), JSON.stringify(aliases));
    } else {
      window.localStorage.removeItem(aliasStorageKey(userId));
    }
  } catch {
    /* storage unavailable — aliases stay in memory for this session */
  }
  return aliases;
}

export function setAlias(userId, peerId, value) {
  if (!userId || !peerId) return getAliases(userId);
  const aliases = getAliases(userId);
  const alias = normalizeAlias(value);
  if (alias) aliases[peerId] = alias;
  else delete aliases[peerId];
  return saveAliases(userId, aliases);
}

export function clearAlias(userId, peerId) {
  return setAlias(userId, peerId, '');
}

export function resolveAlias(aliases, peerId, username) {
  if (!peerId) return username || '';
  return aliases?.[peerId] || username || '';
}
