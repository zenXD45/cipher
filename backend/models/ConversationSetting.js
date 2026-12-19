import mongoose from 'mongoose';

const conversationSettingSchema = new mongoose.Schema({
  a: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
  b: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
  disappearAfter: { type: Number, default: 0, min: 0 },
  updatedBy: { type: mongoose.Schema.Types.ObjectId, ref: 'User' },
  updatedAt: { type: Date, default: Date.now }
});

conversationSettingSchema.index({ a: 1, b: 1 }, { unique: true });

export const ConversationSetting =
  mongoose.models.ConversationSetting ||
  mongoose.model('ConversationSetting', conversationSettingSchema);
