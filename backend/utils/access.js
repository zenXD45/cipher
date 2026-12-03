import mongoose from 'mongoose';
import { Connection } from '../models/Connection.js';
import { Message } from '../models/Message.js';

export function connectionPair(idX, idY) {
  return String(idX) < String(idY) ? { a: idX, b: idY } : { a: idY, b: idX };
}

export async function canAccessPeer(me, peerId) {
  if (!mongoose.isValidObjectId(peerId)) return 'invalid';
  if (String(peerId) === String(me)) return 'self';

  const { a, b } = connectionPair(me, peerId);
  if (await Connection.exists({ a, b })) return 'ok';

  const grandfathered = await Message.exists({
    $or: [
      { senderId: me, recipientId: peerId },
      { senderId: peerId, recipientId: me }
    ]
  });
  return grandfathered ? 'ok' : 'not-connected';
}
