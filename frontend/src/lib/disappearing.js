export const DISAPPEARING_OPTIONS = [
  { seconds: 0, label: 'Off' },
  { seconds: 3600, label: '1 hour' },
  { seconds: 86400, label: '24 hours' },
  { seconds: 604800, label: '7 days' }
];

export function disappearingLabel(seconds) {
  return DISAPPEARING_OPTIONS.find((option) => option.seconds === seconds)?.label ?? 'Off';
}
