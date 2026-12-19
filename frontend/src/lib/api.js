import { API_BASE } from './config.js';
import { signDeviceRequest } from './requestSigning.js';

const TOKEN_KEY = 'cipher:token';

export function getToken() {
  return window.localStorage.getItem(TOKEN_KEY);
}

export function setToken(token) {
  if (token) window.localStorage.setItem(TOKEN_KEY, token);
  else window.localStorage.removeItem(TOKEN_KEY);
}

export function tokenPresent() {
  return Boolean(getToken());
}

async function request(path, { method = 'GET', body, bodyString, headers = {} } = {}) {
  const token = getToken();
  const payload = bodyString !== undefined ? bodyString : body ? JSON.stringify(body) : undefined;
  const res = await fetch(`${API_BASE}${path}`, {
    method,
    headers: {
      ...(payload ? { 'Content-Type': 'application/json' } : {}),
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
      ...headers
    },
    body: payload
  });

  let data = null;
  try {
    data = await res.json();
  } catch {
    /* empty or non-JSON body */
  }

  // A failed re-auth for reset/delete is retryable in its dialog; a 401 there
  // must not sign the user out of the session that is asking them to confirm.
  const retryableAuthPaths = new Set(['/api/identity/reset', '/api/account']);
  if (res.status === 401 && token && path !== '/api/auth/me' && !retryableAuthPaths.has(path)) {
    window.dispatchEvent(new CustomEvent('cipher:unauthorized'));
  }

  if (!res.ok) {
    const error = new Error(data?.error || `Request failed (${res.status})`);
    error.status = res.status;
    throw error;
  }
  return data;
}

// Signed request from a specific device. The body is serialized once so the
// signature covers exactly the bytes sent; the query is sent but not signed,
// matching the server's path-only canonical.
export async function deviceRequest(path, { method = 'GET', body, deviceId, signPrivateKey } = {}) {
  const bodyString = body === undefined ? '' : JSON.stringify(body);
  const { headers } = await signDeviceRequest({
    deviceId,
    method,
    path: path.split('?')[0],
    bodyString,
    signPrivateKey
  });
  return request(path, {
    method,
    bodyString: body === undefined ? undefined : bodyString,
    headers
  });
}

export const api = {
  deviceRequest,
  health: () => request('/health'),
  signup: (body) => request('/api/auth/signup', { method: 'POST', body }),
  login: (body) => request('/api/auth/login', { method: 'POST', body }),
  logout: () => request('/api/auth/logout', { method: 'POST' }),
  changePassword: (body) => request('/api/auth/password', { method: 'PUT', body }),
  me: () => request('/api/auth/me'),
  updateSettings: (body) => request('/api/auth/settings', { method: 'PUT', body }),
  registerDevice: (body) => request('/api/devices', { method: 'POST', body }),
  devices: () => request('/api/devices'),
  renameDevice: (id, body, device) =>
    deviceRequest(`/api/devices/${encodeURIComponent(id)}`, { method: 'PATCH', body, ...device }),
  startPairing: (id, body, device) =>
    deviceRequest(`/api/devices/${encodeURIComponent(id)}/pair`, { method: 'POST', body, ...device }),
  getPairing: (id) => request(`/api/devices/${encodeURIComponent(id)}/pair`),
  joinPairing: (id, body, device) =>
    deviceRequest(`/api/devices/${encodeURIComponent(id)}/pair/join`, { method: 'POST', body, ...device }),
  certifyDevice: (id, body, device) =>
    deviceRequest(`/api/devices/${encodeURIComponent(id)}/certify`, { method: 'POST', body, ...device }),
  revokeDevice: (id, body, device) =>
    deviceRequest(`/api/devices/${encodeURIComponent(id)}`, { method: 'DELETE', body, ...device }),
  identityChallenge: () => request('/api/identity/challenge', { method: 'POST' }),
  reauthChallenge: () => request('/api/identity/reauth-challenge', { method: 'POST' }),
  bootstrapIdentity: (body) => request('/api/identity/bootstrap', { method: 'POST', body }),
  resetIdentity: (body, device) =>
    deviceRequest('/api/identity/reset', { method: 'POST', body, ...device }),
  verifications: () => request('/api/verifications'),
  putVerification: (peerId, body, device) =>
    deviceRequest(`/api/verifications/${encodeURIComponent(peerId)}`, { method: 'PUT', body, ...device }),
  searchUsers: (q) => request(`/api/users${q ? `?q=${encodeURIComponent(q)}` : ''}`),
  getUser: (id) => request(`/api/users/${id}`),
  blockedUsers: () => request('/api/users/blocked'),
  blockUser: (id) => request(`/api/users/${encodeURIComponent(id)}/block`, { method: 'POST' }),
  unblockUser: (id) => request(`/api/users/${encodeURIComponent(id)}/block`, { method: 'DELETE' }),
  removeConnection: (id) => request(`/api/users/${encodeURIComponent(id)}/remove`, { method: 'POST' }),
  patchAccount: (body) => request('/api/account', { method: 'PATCH', body }),
  deleteAccount: (body) => request('/api/account', { method: 'DELETE', body }),
  conversations: () => request('/api/conversations'),
  thread: (peerId, before, limit) => {
    const params = new URLSearchParams();
    if (before) params.set('before', before);
    if (limit) params.set('limit', String(limit));
    const qs = params.toString();
    return request(`/api/messages/${peerId}${qs ? `?${qs}` : ''}`);
  },
  // Once identity exists, thread reads must be signed by a certified device.
  threadSigned: (peerId, before, limit, device) => {
    const params = new URLSearchParams();
    if (before) params.set('before', before);
    if (limit) params.set('limit', String(limit));
    const qs = params.toString();
    return deviceRequest(`/api/messages/${peerId}${qs ? `?${qs}` : ''}`, device);
  },
  sendMessage: (peerId, body) => request(`/api/messages/${peerId}`, { method: 'POST', body }),
  markRead: (messageId) => request(`/api/messages/${messageId}/read`, { method: 'POST' }),
  setDisappearing: (peerId, seconds, device) => {
    const path = `/api/conversations/${encodeURIComponent(peerId)}/disappearing`;
    if (device?.deviceId && device?.signPrivateKey) {
      return deviceRequest(path, { method: 'PUT', body: { seconds }, ...device });
    }
    return request(path, { method: 'PUT', body: { seconds } });
  },
  deleteMessage: (messageId, device) => {
    const path = `/api/messages/${encodeURIComponent(messageId)}`;
    if (device?.deviceId && device?.signPrivateKey) {
      return deviceRequest(path, { method: 'DELETE', ...device });
    }
    return request(path, { method: 'DELETE' });
  },
  createInvite: () => request('/api/invites', { method: 'POST' }),
  previewInvite: (token) => request('/api/invites/preview', { method: 'POST', body: { token } }),
  acceptInvite: (token) => request('/api/invites/accept', { method: 'POST', body: { token } }),
  invites: () => request('/api/invites'),
  revokeInvite: (id) => request(`/api/invites/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  pushPublicKey: () => request('/api/push/public-key'),
  // Once this browser has a device, sign push subscribe so the row is
  // device-scoped. A certified device without the identity bundle still signs;
  // only pre-identity device state keeps the legacy unsigned call.
  subscribePush: (body, device) => {
    if (device?.deviceId && device?.signKeys?.privateKey) {
      return deviceRequest('/api/push/subscribe', {
        method: 'POST',
        body,
        deviceId: device.deviceId,
        signPrivateKey: device.signKeys.privateKey
      });
    }
    return request('/api/push/subscribe', { method: 'POST', body });
  },
  unsubscribePush: (endpoint) => request('/api/push/subscribe', { method: 'DELETE', body: { endpoint } })
};