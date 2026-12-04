import mongoose from 'mongoose';

const activeKeySchema = new mongoose.Schema(
  {
    spki: { type: String, required: true },
    fingerprint: { type: String, required: true, match: /^[0-9a-f]{64}$/ },
    updatedAt: { type: Date, default: Date.now }
  },
  { _id: false }
);

const settingsSchema = new mongoose.Schema(
  {
    readReceipts: { type: Boolean, default: true },
    typingIndicators: { type: Boolean, default: true }
  },
  { _id: false }
);

const identitySchema = new mongoose.Schema(
  {
    masterSpki: { type: String, required: true },
    masterFingerprint: { type: String, required: true, match: /^[0-9a-f]{64}$/ },
    selfSigningSpki: { type: String, required: true },
    selfSigningFingerprint: { type: String, required: true, match: /^[0-9a-f]{64}$/ },
    selfSigningCert: { type: String, required: true },
    userSigningSpki: { type: String, required: true },
    userSigningFingerprint: { type: String, required: true, match: /^[0-9a-f]{64}$/ },
    userSigningCert: { type: String, required: true },
    updatedAt: { type: Date, default: Date.now }
  },
  { _id: false }
);

const deviceListSchema = new mongoose.Schema(
  {
    statement: { type: mongoose.Schema.Types.Mixed, required: true },
    signature: { type: String, required: true },
    epoch: { type: Number, required: true, index: true }
  },
  { _id: false }
);

const bootstrapSchema = new mongoose.Schema(
  {
    tokenHash: { type: String, select: false },
    expiresAt: { type: Date },
    issuedAt: { type: Date }
  },
  { _id: false }
);

const userSchema = new mongoose.Schema(
  {
    username: {
      type: String,
      required: true,
      unique: true,
      lowercase: true,
      trim: true,
      match: /^[a-z0-9_-]{3,24}$/
    },
    email: { type: String, unique: true, sparse: true, lowercase: true, trim: true },
    passwordHash: { type: String },
    googleId: { type: String, unique: true, sparse: true },
    avatar: { type: String, default: '' },
    tokenVersion: { type: Number, default: 0 },
    settings: { type: settingsSchema, default: () => ({}) },
    activeKey: { type: activeKeySchema, default: undefined },
    identity: { type: identitySchema, default: undefined },
    deviceList: { type: deviceListSchema, default: undefined },
    bootstrap: { type: bootstrapSchema, default: undefined },
    createdAt: { type: Date, default: Date.now }
  },
  { minimize: false }
);

userSchema.set('toJSON', {
  virtuals: true,
  versionKey: false,
  transform(doc, ret) {
    ret.id = doc.id;
    delete ret._id;
    return ret;
  }
});

export const User = mongoose.models.User || mongoose.model('User', userSchema);