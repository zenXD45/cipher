import { GOOGLE_CLIENT_ID } from './config.js';

let loading = null;

function loadGis() {
  if (typeof window === 'undefined') {
    return Promise.reject(new Error('Google sign-in is unavailable'));
  }
  if (window.google?.accounts?.id) return Promise.resolve(window.google.accounts.id);
  if (!GOOGLE_CLIENT_ID) {
    return Promise.reject(new Error('Google sign-in is not configured in this build'));
  }
  loading ??= new Promise((resolve, reject) => {
    const script = document.createElement('script');
    script.src = 'https://accounts.google.com/gsi/client';
    script.async = true;
    script.onload = () => {
      if (window.google?.accounts?.id) resolve(window.google.accounts.id);
      else reject(new Error('Google sign-in failed to initialise'));
    };
    script.onerror = () => {
      loading = null;
      reject(new Error('Could not reach Google sign-in'));
    };
    document.head.appendChild(script);
  });
  return loading;
}

// Requests a fresh Google ID token bound to the server-issued nonce. The reset
// and delete endpoints reject a credential without that nonce claim.
export async function requestGoogleCredential(nonce) {
  if (!nonce) throw new Error('Re-authentication challenge is not ready');
  const id = await loadGis();

  return new Promise((resolve, reject) => {
    let settled = false;
    const settle = (fn, value) => {
      if (settled) return;
      settled = true;
      fn(value);
    };

    try {
      id.initialize({
        client_id: GOOGLE_CLIENT_ID,
        nonce,
        auto_select: false,
        cancel_on_tap_outside: true,
        callback: (response) => {
          if (response?.credential) settle(resolve, response.credential);
          else settle(reject, new Error('Google did not return a credential'));
        }
      });
      id.prompt((notification) => {
        if (notification.isNotDisplayed?.()) {
          settle(reject, new Error('Google sign-in could not be shown in this browser'));
        } else if (notification.isSkippedMoment?.()) {
          settle(reject, new Error('Google sign-in was dismissed'));
        }
      });
    } catch {
      settle(reject, new Error('Google sign-in could not start'));
    }
  });
}
