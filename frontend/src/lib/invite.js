const STORAGE_KEY = 'cipher:invite';
const PREFIX = '/invite/';

export function captureInvite() {
  if (!window.location.pathname.startsWith(PREFIX)) return null;

  let token;
  try {
    token = decodeURIComponent(window.location.pathname.slice(PREFIX.length).split('/')[0]).slice(0, 512);
  } catch {
    return null;
  }
  if (!token) return null;

  try {
    window.sessionStorage.setItem(STORAGE_KEY, token);
  } catch {
    /* storage unavailable */
  }
  window.history.replaceState(null, '', '/');
  return token;
}

export function getStoredInvite() {
  try {
    return window.sessionStorage.getItem(STORAGE_KEY);
  } catch {
    return null;
  }
}

export function forgetInvite() {
  try {
    window.sessionStorage.removeItem(STORAGE_KEY);
  } catch {
    /* storage unavailable */
  }
}

if (typeof window !== 'undefined') {
  window.addEventListener('pageshow', (event) => {
    if (event.persisted && window.location.pathname.startsWith(PREFIX)) {
      window.history.replaceState(null, '', '/');
    }
  });
}
