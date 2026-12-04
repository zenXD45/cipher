import mongoose from 'mongoose';

const challengeSchema = new mongoose.Schema({
  userId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true, index: true },
  purpose: { type: String, enum: ['bootstrap-key', 'google-reauth'], required: true },
  nonceHash: { type: String, required: true, select: false },
  expiresAt: { type: Date, required: true },
  usedAt: { type: Date, default: null },
  createdAt: { type: Date, default: Date.now }
});

challengeSchema.index({ userId: 1, purpose: 1 });
challengeSchema.index({ expiresAt: 1 }, { expireAfterSeconds: 0 });

challengeSchema.set('toJSON', {
  virtuals: true,
  versionKey: false,
  transform(doc, ret) {
    ret.id = doc.id;
    delete ret._id;
    return ret;
  }
});

export const Challenge = mongoose.models.Challenge || mongoose.model('Challenge', challengeSchema);
