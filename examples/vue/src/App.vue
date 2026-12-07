<script setup lang="ts">
import { onMounted, ref } from 'vue';
import { authApi, type ApiKeyRow, type MeResponse, type SessionInfo } from './lib/api';

const email = ref('');
const password = ref('');
const scopes = ref('read:profile');
const session = ref<SessionInfo | null>(null);
const me = ref<MeResponse | null>(null);
const keys = ref<ApiKeyRow[]>([]);
const createdKey = ref<string | null>(null);
const banner = ref('');
const error = ref('');

async function refresh() {
  try {
    const s = await authApi.session();
    const [m, k] = await Promise.all([authApi.me(), authApi.listKeys()]);
    session.value = s;
    me.value = m;
    keys.value = k.api_keys.filter((item) => item.revoked_at === null);
  } catch {
    session.value = null;
    me.value = null;
    keys.value = [];
  }
}

onMounted(() => {
  void refresh();
});

async function handleSignUp() {
  error.value = '';
  banner.value = '';
  try {
    await authApi.signUp(email.value, password.value);
    banner.value = `Signed up ${email.value}. Now sign in.`;
  } catch (err) {
    error.value = err instanceof Error ? err.message : 'Sign up failed';
  }
}

async function handleSignIn() {
  error.value = '';
  banner.value = '';
  try {
    await authApi.signIn(email.value, password.value);
    await refresh();
    banner.value = `Signed in as ${email.value}.`;
  } catch (err) {
    error.value = err instanceof Error ? err.message : 'Sign in failed';
  }
}

async function handleSignOut() {
  error.value = '';
  banner.value = '';
  try {
    await authApi.signOut();
    createdKey.value = null;
    await refresh();
    banner.value = 'Signed out.';
  } catch (err) {
    error.value = err instanceof Error ? err.message : 'Sign out failed';
  }
}

async function handleCreateKey() {
  if (!session.value) return;
  error.value = '';
  banner.value = '';
  try {
    const parsedScopes = scopes.value
      .split(/[\s,]+/)
      .map((s) => s.trim())
      .filter(Boolean);
    const res = await authApi.createKey(session.value.user_id, parsedScopes);
    createdKey.value = res.key;
    const verified = await authApi.verifyKeyWithMe(res.key);
    banner.value = `Issued API key verified via /api/me (${verified.method}).`;
    await refresh();
  } catch (err) {
    error.value = err instanceof Error ? err.message : 'Failed to create key';
  }
}

async function handleRevokeKey(id: string) {
  error.value = '';
  banner.value = '';
  try {
    await authApi.revokeKey(id);
    banner.value = 'API key revoked.';
    await refresh();
  } catch (err) {
    error.value = err instanceof Error ? err.message : 'Failed to revoke key';
  }
}
</script>

<template>
  <main class="mx-auto flex min-h-screen max-w-2xl flex-col gap-6 px-4 py-10">
    <header class="flex items-center justify-between border-b border-stone-800 pb-4">
      <div>
        <h1 class="text-xl font-semibold tracking-tight">Vael Auth Workbench</h1>
        <p class="text-sm text-stone-400">Vue 3 + TypeScript + Tailwind v4</p>
      </div>
      <span class="rounded-md border border-amber-600/40 bg-amber-500/10 px-2 py-0.5 text-xs font-medium text-amber-300">
        {{ session ? 'Authenticated' : 'Signed out' }}
      </span>
    </header>

    <div v-if="banner" role="alert" data-testid="status-banner" class="rounded-lg border border-stone-700 bg-stone-900 px-4 py-3 text-sm text-stone-200">
      {{ banner }}
    </div>
    <div v-if="error" role="alert" data-testid="status-banner" class="rounded-lg border border-red-700/60 bg-red-950/60 px-4 py-3 text-sm text-red-200">
      {{ error }}
    </div>

    <section v-if="!session" class="space-y-4 rounded-xl border border-stone-800 bg-stone-900/80 p-6">
      <h2 class="text-lg font-semibold">Authenticate</h2>
      <div class="space-y-2">
        <label class="block text-sm font-medium text-stone-200" for="email">Email</label>
        <input id="email" v-model="email" type="email" placeholder="ada@example.test" data-testid="auth-email" class="h-9 w-full rounded-md border border-stone-700 bg-stone-950 px-3 text-sm" />
      </div>
      <div class="space-y-2">
        <label class="block text-sm font-medium text-stone-200" for="password">Password</label>
        <input id="password" v-model="password" type="password" placeholder="Minimum 12 characters" data-testid="auth-password" class="h-9 w-full rounded-md border border-stone-700 bg-stone-950 px-3 text-sm" />
      </div>
      <div class="flex gap-3">
        <button type="button" data-testid="btn-sign-up" @click="handleSignUp" class="h-9 rounded-md bg-orange-600 px-4 text-sm font-medium text-white hover:bg-orange-500">
          Sign up
        </button>
        <button type="button" data-testid="btn-sign-in" @click="handleSignIn" class="h-9 rounded-md bg-stone-800 px-4 text-sm font-medium text-stone-100 hover:bg-stone-700">
          Sign in
        </button>
      </div>
    </section>

    <template v-else>
      <section class="space-y-3 rounded-xl border border-stone-800 bg-stone-900/80 p-6">
        <div class="flex items-center justify-between">
          <h2 class="text-lg font-semibold">Active session</h2>
          <button type="button" data-testid="btn-sign-out" @click="handleSignOut" class="h-8 rounded-md border border-stone-700 bg-stone-900 px-3 text-xs font-medium hover:bg-stone-800">
            Sign out
          </button>
        </div>
        <p class="text-sm">User ID: <code class="text-amber-300" data-testid="session-user-id">{{ session.user_id }}</code></p>
        <p class="text-sm">Tenant ID: <code class="text-stone-300">{{ session.tenant_id }}</code></p>
        <p v-if="me" class="text-sm">Method: <code class="text-amber-300">{{ me.method }}</code></p>
      </section>

      <section class="space-y-4 rounded-xl border border-stone-800 bg-stone-900/80 p-6">
        <h2 class="text-lg font-semibold">API keys</h2>
        <div v-if="createdKey" class="rounded-lg border border-stone-700 bg-stone-900 px-4 py-3 text-sm">
          New key: <code class="break-all text-amber-300" data-testid="created-api-key">{{ createdKey }}</code>
        </div>
        <div class="flex gap-2">
          <input v-model="scopes" data-testid="api-key-scopes" class="h-9 flex-1 rounded-md border border-stone-700 bg-stone-950 px-3 text-sm" />
          <button type="button" data-testid="btn-create-key" @click="handleCreateKey" class="h-9 rounded-md bg-orange-600 px-4 text-sm font-medium text-white hover:bg-orange-500">
            Create key
          </button>
        </div>
        <ul class="space-y-2">
          <li v-for="k in keys" :key="k.id" class="flex items-center justify-between rounded-md border border-stone-800 px-3 py-2 text-sm">
            <span><code class="text-amber-300">{{ k.prefix }}</code> <span class="text-stone-400">({{ k.scopes.join(', ') }})</span></span>
            <button type="button" data-testid="btn-revoke-key" @click="handleRevokeKey(k.id)" class="h-8 rounded-md bg-red-700 px-3 text-xs font-medium text-white hover:bg-red-600">
              Revoke
            </button>
          </li>
        </ul>
      </section>
    </template>
  </main>
</template>
