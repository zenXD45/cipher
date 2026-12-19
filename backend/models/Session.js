import mongoose from 'mongoose';

const sessionSchema = new mongoose.Schema({
  sid: { type: String, required: true, unique: true },
  userId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true, index: true },
  deviceId: { type: String, default: null },
  createdAt: { type: Date, default: Date.now },
  revokedAt: { type: Date, default: null },
  expiresAt: { type: Date, required: true }
});

sessionSchema.index({ expiresAt: 1 }, { expireAfterSeconds: 0 });
sessionSchema.index({ userId: 1, deviceId: 1 });

export const Session = mongoose.models.Session || mongoose.model('Session', sessionSchema);
