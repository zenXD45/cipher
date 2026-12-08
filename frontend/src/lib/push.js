import { api } from './api.js';

export const PUSH_UNSUPPORTED = 'This browser does not support notifications.';
export const PUSH_DISABLED = 'Notifications are not configured on this server yet.';
export const PUSH_BLOCKED = 'Notifications are blocked in your browser settings.';

// Browsers report push failures by name; show the real one instead of a
// generic line, so a blocked FCM relay or an old subscription is diagnosable.
export function pushFailureGuidance(error) {
  const name = error?.name ?? '';
  const message = String(error?.message ?? '').trim();
  if (name === 'AbortError') {
    return 'The browser could not reach a push service. On Helium, allow push under Settings, Privacy, Services, then try again.';
  }
  if (name === 'NotAllowedError') return PUSH_BLOCKED;
  if (name === 'InvalidStateError') {
    return 'This browser has a stale notification subscription. Reload the page and try again.';
  }
  if (message) return `Notifications could not be enabled: ${message}`;
  return 'Could not update notifications on this device.';
}

export function pushSupported() {
  return (
    typeof window !== 'undefined' &&
    typeof navigator !== 'undefined' &&
    'serviceWorker' in navigator &&
    'PushManager' in window &&
    'Notification' in window
  );
}

export function registerPushWorker() {
  if (!pushSupported()) return Promise.resolve(null);
  return navigator.serviceWorker
    .register('/sw.js', { scope: '/' })
    .catch(() => null);
}

function urlBase64ToUint8Array(value) {
  const padding = '='.repeat((4 - (value.length % 4)) % 4);
  const base64 = (value + padding).replace(/-/g, '+').replace(/_/g, '/');
  const raw = window.atob(base64);
  const bytes = new Uint8Array(raw.length);
  for (let i = 0; i < raw.length; i += 1) bytes[i] = raw.charCodeAt(i);
  return bytes;
}

export async function currentPushSubscription() {
  if (!pushSupported()) return null;
  try {
    const registration = await navigator.serviceWorker.getRegistration();
    return registration ? await registration.pushManager.getSubscription() : null;
  } catch {
    return null;
  }
}

export async function enablePush(device) {
  if (!pushSupported()) return { ok: false, guidance: PUSH_UNSUPPORTED };

  const state = await api.pushPublicKey();
  if (!state?.enabled || !state.publicKey) return { ok: false, guidance: PUSH_DISABLED };

  if (Notification.permission === 'denied') return { ok: false, guidance: PUSH_BLOCKED };
  const permission =
    Notification.permission === 'granted'
      ? 'granted'
      : await Notification.requestPermission();
  if (permission !== 'granted') return { ok: false, guidance: PUSH_BLOCKED };

  const registration =
    (await navigator.serviceWorker.getRegistration()) || (await registerPushWorker());
  if (!registration) return { ok: false, guidance: PUSH_UNSUPPORTED };

  await navigator.serviceWorker.ready;
  try {
    let subscription = await registration.pushManager.getSubscription();
    if (!subscription) {
      subscription = await registration.pushManager.subscribe({
        userVisibleOnly: true,
        applicationServerKey: urlBase64ToUint8Array(state.publicKey)
      });
    }

    const keys = subscription.toJSON()?.keys || {};
    await api.subscribePush(
      {
        endpoint: subscription.endpoint,
        keys: { p256dh: keys.p256dh, auth: keys.auth }
      },
      device
    );
  } catch (error) {
    return { ok: false, guidance: pushFailureGuidance(error) };
  }
  return { ok: true, guidance: 'Notifications are on for this device.' };
}

export async function disablePush() {
  const subscription = await currentPushSubscription();
  if (!subscription) return { ok: true, guidance: 'Notifications are off for this device.' };

  try {
    await api.unsubscribePush(subscription.endpoint);
  } catch {
    // Still drop the local subscription even if the server cannot be reached.
  }
  await subscription.unsubscribe();
  return { ok: true, guidance: 'Notifications are off for this device.' };
}
