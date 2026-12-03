import mongoose from 'mongoose';

const inviteSchema = new mongoose.Schema({
  tokenHash: {
    type: String,
    required: true,
    unique: true,
    select: false,
    match: /^[0-9a-f]{64}$/
  },
  creatorId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true, index: true },
  expiresAt: { type: Date, required: true },
  usedAt: { type: Date, default: null },
  usedBy: { type: mongoose.Schema.Types.ObjectId, ref: 'User', default: null },
  revokedAt: { type: Date, default: null },
  createdAt: { type: Date, default: Date.now }
});

inviteSchema.index({ expiresAt: 1 }, { expireAfterSeconds: 0 });

inviteSchema.set('toJSON', {
  virtuals: true,
  versionKey: false,
  transform(doc, ret) {
    ret.id = doc.id;
    delete ret._id;
    return ret;
  }
});

export const Invite = mongoose.models.Invite || mongoose.model('Invite', inviteSchema);
