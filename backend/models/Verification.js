import mongoose from 'mongoose';

const verificationSchema = new mongoose.Schema({
  userId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
  peerId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
  peerMasterFingerprint: { type: String, required: true, match: /^[0-9a-f]{64}$/ },
  signerDeviceId: { type: String, required: true },
  deviceEpoch: { type: Number, required: true },
  signature: { type: String, required: true },
  createdAt: { type: Date, default: Date.now }
});

verificationSchema.index({ userId: 1, peerId: 1 }, { unique: true });
verificationSchema.index({ userId: 1 });

verificationSchema.set('toJSON', {
  virtuals: true,
  versionKey: false,
  transform(doc, ret) {
    ret.id = doc.id;
    delete ret._id;
    return ret;
  }
});

export const Verification = mongoose.models.Verification || mongoose.model('Verification', verificationSchema);
