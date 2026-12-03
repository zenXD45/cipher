import { createContext, useCallback, useContext, useEffect, useMemo, useState } from 'react';
import {
  clearAlias as clearStoredAlias,
  getAliases,
  resolveAlias,
  setAlias as setStoredAlias
} from '../lib/aliases.js';
import { useAuth } from './AuthContext.jsx';

const AliasContext = createContext(null);

export function AliasProvider({ children }) {
  const { user } = useAuth();
  const userId = user?.id || null;
  const [aliases, setAliases] = useState(() => getAliases(userId));

  // One slot per account: switching accounts reloads a different map.
  useEffect(() => {
    setAliases(getAliases(userId));
  }, [userId]);

  const setAlias = useCallback(
    (peerId, value) => {
      if (!userId) return;
      setAliases(setStoredAlias(userId, peerId, value));
    },
    [userId]
  );

  const clearAlias = useCallback(
    (peerId) => {
      if (!userId) return;
      setAliases(clearStoredAlias(userId, peerId));
    },
    [userId]
  );

  const resolve = useCallback(
    (peerId, username) => resolveAlias(aliases, peerId, username),
    [aliases]
  );

  const value = useMemo(
    () => ({ aliases, setAlias, clearAlias, resolve }),
    [aliases, setAlias, clearAlias, resolve]
  );

  return <AliasContext.Provider value={value}>{children}</AliasContext.Provider>;
}

export function useAliases() {
  const ctx = useContext(AliasContext);
  if (!ctx) throw new Error('useAliases must be used inside AliasProvider');
  return ctx;
}
