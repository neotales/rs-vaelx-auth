export interface SessionInfo {
  user_id: string;
  tenant_id: string;
  expires_at: number;
}

export interface MeResponse {
  user_id: string;
  tenant_id: string;
  method: string;
  scopes: string[];
}

export interface ApiKeyRow {
  id: string;
  prefix: string;
  name: string | null;
  scopes: string[];
  expires_at: number | null;
  revoked_at: number | null;
  created_at: number;
}

async function requestJson<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await fetch(url, {
    credentials: 'include',
    headers: {
      'Content-Type': 'application/json',
      ...(init?.headers ?? {}),
    },
    ...init,
  });
  if (res.status === 204) {
    return undefined as T;
  }
  const text = await res.text();
  const data = text ? JSON.parse(text) : null;
  if (!res.ok) {
    throw new Error(data?.error ?? `HTTP ${res.status}`);
  }
  return data as T;
}

export const authApi = {
  signUp: (email: string, password: string) =>
    requestJson('/api/auth/sign-up', {
      method: 'POST',
      body: JSON.stringify({ email, password }),
    }),
  signIn: (email: string, password: string) =>
    requestJson('/api/auth/sign-in', {
      method: 'POST',
      body: JSON.stringify({ email, password }),
    }),
  signOut: () =>
    requestJson<void>('/api/auth/sign-out', {
      method: 'POST',
    }),
  session: () => requestJson<SessionInfo>('/api/auth/session'),
  me: () => requestJson<MeResponse>('/api/me'),
  verifyKeyWithMe: (secret: string) =>
    requestJson<MeResponse>('/api/me', {
      headers: { Authorization: `Bearer ${secret}` },
    }),
  listKeys: () => requestJson<{ api_keys: ApiKeyRow[] }>('/api/auth/api-keys'),
  createKey: (userId: string, scopes: string[]) =>
    requestJson<{ key: string }>('/api/auth/api-keys', {
      method: 'POST',
      body: JSON.stringify({
        user_id: userId,
        scopes,
        expires_at: new Date(Date.now() + 30 * 86400 * 1000).toISOString(),
      }),
    }),
  revokeKey: (id: string) =>
    requestJson<void>(`/api/auth/api-keys/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    }),
};
