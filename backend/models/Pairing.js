import mongoose from 'mongoose';

const pairingSchema = new mongoose.Schema({
  userId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true, index: true },
  pairId: { type: String, required: true, unique: true },
  newDeviceId: { type: String, required: true },
  approverDeviceId: { type: String, required: true },
  approverEphPub: { type: String, required: true },
  newDeviceEphPub: { type: String },
  nonce: { type: String, required: true },
  expiresAt: { type: Date, required: true },
  createdAt: { type: Date, default: Date.now }
});

pairingSchema.index({ userId: 1, newDeviceId: 1 }, { unique: true });
pairingSchema.index({ expiresAt: 1 }, { expireAfterSeconds: 0 });

pairingSchema.set('toJSON', {
  virtuals: true,
  versionKey: false,
  transform(doc, ret) {
    ret.id = doc.id;
    delete ret._id;
    return ret;
  }
});

export const Pairing = mongoose.models.Pairing || mongoose.model('Pairing', pairingSchema);
