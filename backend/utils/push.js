import webpush from 'web-push';
import config from '../config/index.js';
import { PushSubscription } from '../models/PushSubscription.js';

export const GENERIC_NOTIFICATION = Object.freeze({ title: 'Cipher', body: 'New sealed message' });
export const GENERIC_PAYLOAD = JSON.stringify(GENERIC_NOTIFICATION);

let injectedSender = null;

// Tests inject a sender so delivery never touches the network.
export function setPushSender(sender) {
  injectedSender = sender;
}

export function resetPushSender() {
  injectedSender = null;
}

function senderFor() {
  if (injectedSender) return injectedSender;
  webpush.setVapidDetails(config.vapidSubject, config.vapidPublicKey, config.vapidPrivateKey);
  return webpush.sendNotification;
}

export function notifyNewMessage(userId) {
  if (!config.pushEnabled) return;

  // Fire-and-forget: callers must never wait on delivery.
  void (async () => {
    let send;
    try {
      send = senderFor();
    } catch {
      console.warn('[push] delivery disabled: invalid VAPID configuration');
      return;
    }

    let subscriptions;
    try {
      subscriptions = await PushSubscription.find({ userId }).lean();
    } catch {
      return;
    }

    await Promise.all(
      subscriptions.map(async (subscription) => {
        try {
          await send(
            {
              endpoint: subscription.endpoint,
              keys: { p256dh: subscription.keys.p256dh, auth: subscription.keys.auth }
            },
            GENERIC_PAYLOAD
          );
        } catch (err) {
          if (err?.statusCode === 404 || err?.statusCode === 410) {
            await PushSubscription.deleteOne({ _id: subscription._id }).catch(() => {});
          } else {
            console.warn('[push] delivery failed');
          }
        }
      })
    );
  })().catch(() => {});
}
