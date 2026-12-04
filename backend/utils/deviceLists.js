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

// Atomically stores the next statement only if the stored epoch is still the
// previous one (compare-and-swap). Epoch 1 matches an absent/empty list. This
// makes the device-list advance single-winner so a concurrent certify cannot
// mark two devices certified while only one lands in the signed list (D11/D21).
export async function storeStatement(userId, statement, signature) {
  const prevEpoch = statement.epoch - 1;
  const filter =
    prevEpoch === 0
      ? { _id: userId, $or: [{ 'deviceList.epoch': { $exists: false } }, { 'deviceList.epoch': { $lt: 1 } }] }
      : { _id: userId, 'deviceList.epoch': prevEpoch };
  const result = await User.updateOne(filter, {
    $set: { deviceList: { statement, signature, epoch: statement.epoch } }
  });
  if (result.matchedCount === 0) {
    throw new DeviceListError('Device list already advanced', 409);
  }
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
