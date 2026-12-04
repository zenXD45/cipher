import { User } from '../models/User.js';
import { validateDeviceListDelta } from './deviceCrypto.js';

// A typed failure for device-list transitions, so controllers can distinguish
// a malformed delta (400) from an already-advanced list (409, replay/fork).
export class DeviceListError extends Error {
  constructor(message, status = 400) {
    super(message);
    this.name = 'DeviceListError';
    this.status = status;
  }
}

// The stored signed statement, or null when the account has none.
export function currentStatement(user) {
  return user?.deviceList?.statement ?? null;
}

export async function storeStatement(userId, statement, signature) {
  await User.updateOne(
    { _id: userId },
    { $set: { deviceList: { statement, signature, epoch: statement.epoch } } }
  );
}

// Validates `next` as `previous` plus exactly the one expected change. Throws
// DeviceListError: 409 when the list has already advanced or rolled back
// (replay/fork), 400 for any other malformed transition.
export function assertOneDelta(previous, next, expected) {
  if (previous && next && next.epoch <= previous.epoch) {
    throw new DeviceListError('Device list already advanced', 409);
  }
  const result = validateDeviceListDelta(previous, next, expected);
  if (!result.ok) throw new DeviceListError(result.error);
}
