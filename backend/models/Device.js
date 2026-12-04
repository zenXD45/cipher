import mongoose from 'mongoose';

const deviceSchema = new mongoose.Schema({
  userId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true, index: true },
  deviceId: { type: String, required: true, unique: true },
  name: { type: String, required: true, maxlength: 40 },
  messageSpki: { type: String, required: true },
  messageFingerprint: { type: String, required: true, match: /^[0-9a-f]{64}$/ },
  signSpki: { type: String, required: true },
  signFingerprint: { type: String, required: true, match: /^[0-9a-f]{64}$/ },
  certificate: { type: String },
  status: { type: String, enum: ['pending', 'certified', 'revoked'], required: true },
  certifiedBy: { type: String },
  certifiedEpoch: { type: Number },
  revokedEpoch: { type: Number },
  lastSeenAt: { type: Date },
  expiresAt: { type: Date },
  createdAt: { type: Date, default: Date.now }
});

deviceSchema.index({ userId: 1, messageFingerprint: 1 }, { unique: true });
deviceSchema.index({ userId: 1, signFingerprint: 1 }, { unique: true });
deviceSchema.index({ userId: 1, status: 1 });
deviceSchema.index({ userId: 1, expiresAt: 1 });

deviceSchema.set('toJSON', {
  virtuals: true,
  versionKey: false,
  transform(doc, ret) {
    ret.id = doc.id;
    delete ret._id;
    return ret;
  }
});

export const Device = mongoose.models.Device || mongoose.model('Device', deviceSchema);
