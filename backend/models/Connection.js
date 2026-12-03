import mongoose from 'mongoose';

const connectionSchema = new mongoose.Schema({
  a: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
  b: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
  removedAt: { type: Date, default: null },
  createdAt: { type: Date, default: Date.now }
});

connectionSchema.index({ a: 1, b: 1 }, { unique: true });
connectionSchema.index({ b: 1 });

connectionSchema.set('toJSON', {
  virtuals: true,
  versionKey: false,
  transform(doc, ret) {
    ret.id = doc.id;
    delete ret._id;
    return ret;
  }
});

export const Connection = mongoose.models.Connection || mongoose.model('Connection', connectionSchema);
