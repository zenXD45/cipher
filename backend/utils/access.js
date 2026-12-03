import mongoose from 'mongoose';
import { Block } from '../models/Block.js';
import { Connection } from '../models/Connection.js';
import { Message } from '../models/Message.js';

export function connectionPair(idX, idY) {
  return String(idX) < String(idY) ? { a: idX, b: idY } : { a: idY, b: idX };
}

export async function isBlocked(idX, idY) {
  return Boolean(
    await Block.exists({
      $or: [
        { blockerId: idX, blockedId: idY },
        { blockerId: idY, blockedId: idX }
      ]
    })
  );
}

// Peers whose conversation must be hidden from `me`: any block in either
// direction, or a connection the pair removed.
export async function hiddenPeerIds(me) {
  const [blocks, removed] = await Promise.all([
    Block.find({ $or: [{ blockerId: me }, { blockedId: me }] })
      .select('blockerId blockedId')
      .lean(),
    Connection.find({ $or: [{ a: me }, { b: me }], removedAt: { $ne: null } })
      .select('a b')
      .lean()
  ]);

  const hidden = new Set();
  for (const block of blocks) {
    hidden.add(String(block.blockerId) === String(me) ? String(block.blockedId) : String(block.blockerId));
  }
  for (const conn of removed) {
    hidden.add(String(conn.a) === String(me) ? String(conn.b) : String(conn.a));
  }
  return hidden;
}

export async function canAccessPeer(me, peerId) {
  if (!mongoose.isValidObjectId(peerId)) return 'invalid';
  if (String(peerId) === String(me)) return 'self';
  if (await isBlocked(me, peerId)) return 'blocked';

  const { a, b } = connectionPair(me, peerId);
  const connection = await Connection.findOne({ a, b }).select('removedAt').lean();
  if (connection) return connection.removedAt ? 'removed' : 'ok';

  const grandfathered = await Message.exists({
    $or: [
      { senderId: me, recipientId: peerId },
      { senderId: peerId, recipientId: me }
    ]
  });
  return grandfathered ? 'ok' : 'not-connected';
}
