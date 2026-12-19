import mongoose from 'mongoose';

const sealedCopySchema = new mongoose.Schema(
  {
    ct: { type: String, required: true },
    iv: { type: String, required: true },
    alg: { type: String, required: true, default: 'AES-GCM' }
  },
  { _id: false }
);

const keyCopySchema = new mongoose.Schema(
  {
    userId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
    deviceId: { type: String, required: true },
    keyId: { type: String, required: true },
    wrappedKey: { type: String, required: true }
  },
  { _id: false }
);

const messageSchema = new mongoose.Schema({
  senderId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true, index: true },
  recipientId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true, index: true },
  payload: {
    forSender: { type: sealedCopySchema },
    forRecipient: { type: sealedCopySchema },
    v: { type: Number, enum: [2] },
    ct: { type: String },
    iv: { type: String },
    alg: { type: String },
    keys: { type: [keyCopySchema] }
  },
  senderDeviceId: { type: String },
  senderDevice: { type: mongoose.Schema.Types.Mixed },
  senderEpoch: { type: Number },
  recipientEpoch: { type: Number },
  signature: { type: String },
  keyId: { type: String, match: /^[0-9a-f]{64}$/ },
  nonce: { type: String },
  readAt: { type: Date, default: null, index: true },
  expiresAt: { type: Date, default: null },
  deletedAt: { type: Date, default: null },
  createdAt: { type: Date, default: Date.now, index: true }
});

messageSchema.index({ senderId: 1, recipientId: 1, createdAt: -1 });
messageSchema.index({ recipientId: 1, readAt: 1 });
messageSchema.index({ expiresAt: 1 }, { expireAfterSeconds: 0 });

messageSchema.set('toJSON', {
  virtuals: true,
  versionKey: false,
  transform(doc, ret) {
    ret.id = doc.id;
    delete ret._id;
    return ret;
  }
});

export const Message = mongoose.models.Message || mongoose.model('Message', messageSchema);