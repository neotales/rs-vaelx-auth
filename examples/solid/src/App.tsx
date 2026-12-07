import { For, Show, createSignal, onMount } from 'solid-js';
import { authApi, type ApiKeyRow, type MeResponse, type SessionInfo } from './lib/api';

export default function App() {
  const [email, setEmail] = createSignal('');
  const [password, setPassword] = createSignal('');
  const [scopes, setScopes] = createSignal('read:profile');
  const [session, setSession] = createSignal<SessionInfo | null>(null);
  const [me, setMe] = createSignal<MeResponse | null>(null);
  const [keys, setKeys] = createSignal<ApiKeyRow[]>([]);
  const [createdKey, setCreatedKey] = createSignal<string | null>(null);
  const [banner, setBanner] = createSignal('');
  const [error, setError] = createSignal('');

  async function refresh() {
    try {
      const s = await authApi.session();
      const [m, k] = await Promise.all([authApi.me(), authApi.listKeys()]);
      setSession(s);
      setMe(m);
      setKeys(k.api_keys.filter((item) => item.revoked_at === null));
    } catch {
      setSession(null);
      setMe(null);
      setKeys([]);
    }
  }

  onMount(() => {
    void refresh();
  });

  async function handleSignUp() {
    setError('');
    setBanner('');
    try {
      await authApi.signUp(email(), password());
      setBanner(`Signed up ${email()}. Now sign in.`);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Sign up failed');
    }
  }

  async function handleSignIn() {
    setError('');
    setBanner('');
    try {
      await authApi.signIn(email(), password());
      await refresh();
      setBanner(`Signed in as ${email()}.`);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Sign in failed');
    }
  }

  async function handleSignOut() {
    setError('');
    setBanner('');
    try {
      await authApi.signOut();
      setCreatedKey(null);
      await refresh();
      setBanner('Signed out.');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Sign out failed');
    }
  }

  async function handleCreateKey() {
    const current = session();
    if (!current) return;
    setError('');
    setBanner('');
    try {
      const parsedScopes = scopes()
        .split(/[\s,]+/)
        .map((s) => s.trim())
        .filter(Boolean);
      const res = await authApi.createKey(current.user_id, parsedScopes);
      setCreatedKey(res.key);
      const verified = await authApi.verifyKeyWithMe(res.key);
      setBanner(`Issued API key verified via /api/me (${verified.method}).`);
      await refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to create API key');
    }
  }

  async function handleRevokeKey(id: string) {
    setError('');
    setBanner('');
    try {
      await authApi.revokeKey(id);
      setBanner('API key revoked.');
      await refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to revoke API key');
    }
  }

  return (
    <main class="mx-auto flex min-h-screen max-w-2xl flex-col gap-6 px-4 py-10">
      <header class="flex items-center justify-between border-b border-stone-800 pb-4">
        <div>
          <h1 class="text-xl font-semibold tracking-tight">Vael Auth Workbench</h1>
          <p class="text-sm text-stone-400">SolidJS + TypeScript + Tailwind v4</p>
        </div>
        <span class="rounded-md border border-amber-600/40 bg-amber-500/10 px-2 py-0.5 text-xs font-medium text-amber-300">
          {session() ? 'Authenticated' : 'Signed out'}
        </span>
      </header>

      <Show when={banner()}>
        <div role="alert" data-testid="status-banner" class="rounded-lg border border-stone-700 bg-stone-900 px-4 py-3 text-sm text-stone-200">
          {banner()}
        </div>
      </Show>
      <Show when={error()}>
        <div role="alert" data-testid="status-banner" class="rounded-lg border border-red-700/60 bg-red-950/60 px-4 py-3 text-sm text-red-200">
          {error()}
        </div>
      </Show>

      <Show
        when={session()}
        fallback={
          <section class="space-y-4 rounded-xl border border-stone-800 bg-stone-900/80 p-6">
            <h2 class="text-lg font-semibold">Authenticate</h2>
            <div class="space-y-2">
              <label class="block text-sm font-medium text-stone-200" for="email">
                Email
              </label>
              <input
                id="email"
                type="email"
                value={email()}
                onInput={(e) => setEmail(e.currentTarget.value)}
                placeholder="ada@example.test"
                data-testid="auth-email"
                class="h-9 w-full rounded-md border border-stone-700 bg-stone-950 px-3 text-sm"
              />
            </div>
            <div class="space-y-2">
              <label class="block text-sm font-medium text-stone-200" for="password">
                Password
              </label>
              <input
                id="password"
                type="password"
                value={password()}
                onInput={(e) => setPassword(e.currentTarget.value)}
                placeholder="Minimum 12 characters"
                data-testid="auth-password"
                class="h-9 w-full rounded-md border border-stone-700 bg-stone-950 px-3 text-sm"
              />
            </div>
            <div class="flex gap-3">
              <button
                type="button"
                data-testid="btn-sign-up"
                onClick={() => void handleSignUp()}
                class="h-9 rounded-md bg-orange-600 px-4 text-sm font-medium text-white hover:bg-orange-500"
              >
                Sign up
              </button>
              <button
                type="button"
                data-testid="btn-sign-in"
                onClick={() => void handleSignIn()}
                class="h-9 rounded-md bg-stone-800 px-4 text-sm font-medium text-stone-100 hover:bg-stone-700"
              >
                Sign in
              </button>
            </div>
          </section>
        }
      >
        {(current) => (
          <>
            <section class="space-y-3 rounded-xl border border-stone-800 bg-stone-900/80 p-6">
              <div class="flex items-center justify-between">
                <h2 class="text-lg font-semibold">Active session</h2>
                <button
                  type="button"
                  data-testid="btn-sign-out"
                  onClick={() => void handleSignOut()}
                  class="h-8 rounded-md border border-stone-700 bg-stone-900 px-3 text-xs font-medium hover:bg-stone-800"
                >
                  Sign out
                </button>
              </div>
              <p class="text-sm">
                User ID:{' '}
                <code class="text-amber-300" data-testid="session-user-id">
                  {current().user_id}
                </code>
              </p>
              <p class="text-sm">
                Tenant ID: <code class="text-stone-300">{current().tenant_id}</code>
              </p>
              <Show when={me()}>
                {(profile) => (
                  <p class="text-sm">
                    Method: <code class="text-amber-300">{profile().method}</code>
                  </p>
                )}
              </Show>
            </section>

            <section class="space-y-4 rounded-xl border border-stone-800 bg-stone-900/80 p-6">
              <h2 class="text-lg font-semibold">API keys</h2>
              <Show when={createdKey()}>
                {(secret) => (
                  <div class="rounded-lg border border-stone-700 bg-stone-900 px-4 py-3 text-sm">
                    New key:{' '}
                    <code class="break-all text-amber-300" data-testid="created-api-key">
                      {secret()}
                    </code>
                  </div>
                )}
              </Show>
              <div class="flex gap-2">
                <input
                  value={scopes()}
                  onInput={(e) => setScopes(e.currentTarget.value)}
                  data-testid="api-key-scopes"
                  class="h-9 flex-1 rounded-md border border-stone-700 bg-stone-950 px-3 text-sm"
                />
                <button
                  type="button"
                  data-testid="btn-create-key"
                  onClick={() => void handleCreateKey()}
                  class="h-9 rounded-md bg-orange-600 px-4 text-sm font-medium text-white hover:bg-orange-500"
                >
                  Create key
                </button>
              </div>
              <ul class="space-y-2">
                <For each={keys()}>
                  {(k) => (
                    <li class="flex items-center justify-between rounded-md border border-stone-800 px-3 py-2 text-sm">
                      <span>
                        <code class="text-amber-300">{k.prefix}</code>{' '}
                        <span class="text-stone-400">({k.scopes.join(', ')})</span>
                      </span>
                      <button
                        type="button"
                        data-testid="btn-revoke-key"
                        onClick={() => void handleRevokeKey(k.id)}
                        class="h-8 rounded-md bg-red-700 px-3 text-xs font-medium text-white hover:bg-red-600"
                      >
                        Revoke
                      </button>
                    </li>
                  )}
                </For>
              </ul>
            </section>
          </>
        )}
      </Show>
    </main>
  );
}
