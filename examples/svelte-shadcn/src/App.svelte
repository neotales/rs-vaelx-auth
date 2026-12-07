<script lang="ts">
  import { onMount } from 'svelte';
  import Alert from '$lib/components/ui/Alert.svelte';
  import Badge from '$lib/components/ui/Badge.svelte';
  import Button from '$lib/components/ui/Button.svelte';
  import Card from '$lib/components/ui/Card.svelte';
  import Input from '$lib/components/ui/Input.svelte';
  import Label from '$lib/components/ui/Label.svelte';
  import { authApi, type ApiKeyRow, type MeResponse, type SessionInfo } from '$lib/api';

  let email = $state('');
  let password = $state('');
  let scopes = $state('read:profile');
  let session = $state<SessionInfo | null>(null);
  let me = $state<MeResponse | null>(null);
  let keys = $state<ApiKeyRow[]>([]);
  let createdKey = $state<string | null>(null);
  let banner = $state('');
  let error = $state('');

  async function refresh() {
    try {
      const s = await authApi.session();
      const [m, k] = await Promise.all([authApi.me(), authApi.listKeys()]);
      session = s;
      me = m;
      keys = k.api_keys.filter((item) => item.revoked_at === null);
    } catch {
      session = null;
      me = null;
      keys = [];
    }
  }

  onMount(() => {
    void refresh();
  });

  async function handleSignUp() {
    error = '';
    banner = '';
    try {
      await authApi.signUp(email, password);
      banner = `Signed up ${email}. Now sign in.`;
    } catch (err) {
      error = err instanceof Error ? err.message : 'Sign up failed';
    }
  }

  async function handleSignIn() {
    error = '';
    banner = '';
    try {
      await authApi.signIn(email, password);
      await refresh();
      banner = `Signed in as ${email}.`;
    } catch (err) {
      error = err instanceof Error ? err.message : 'Sign in failed';
    }
  }

  async function handleSignOut() {
    error = '';
    banner = '';
    try {
      await authApi.signOut();
      createdKey = null;
      await refresh();
      banner = 'Signed out.';
    } catch (err) {
      error = err instanceof Error ? err.message : 'Sign out failed';
    }
  }

  async function handleCreateKey() {
    if (!session) return;
    error = '';
    banner = '';
    try {
      const parsedScopes = scopes
        .split(/[\s,]+/)
        .map((s) => s.trim())
        .filter(Boolean);
      const res = await authApi.createKey(session.user_id, parsedScopes);
      createdKey = res.key;
      const verified = await authApi.verifyKeyWithMe(res.key);
      banner = `Issued API key verified via /api/me (${verified.method}).`;
      await refresh();
    } catch (err) {
      error = err instanceof Error ? err.message : 'Failed to create API key';
    }
  }

  async function handleRevokeKey(id: string) {
    error = '';
    banner = '';
    try {
      await authApi.revokeKey(id);
      banner = 'API key revoked.';
      await refresh();
    } catch (err) {
      error = err instanceof Error ? err.message : 'Failed to revoke API key';
    }
  }
</script>

<main class="mx-auto flex min-h-screen max-w-2xl flex-col gap-6 px-4 py-10">
  <header class="flex items-center justify-between border-b border-stone-800 pb-4">
    <div>
      <h1 class="text-xl font-semibold tracking-tight">Vael Auth Workbench</h1>
      <p class="text-sm text-stone-400">Svelte 5 + shadcn-svelte + Tailwind v4</p>
    </div>
    <Badge>{session ? 'Authenticated' : 'Signed out'}</Badge>
  </header>

  {#if banner}
    <Alert data-testid="status-banner">{banner}</Alert>
  {/if}
  {#if error}
    <Alert variant="destructive" data-testid="status-banner">{error}</Alert>
  {/if}

  {#if !session}
    <Card class="space-y-4">
      <h2 class="text-lg font-semibold">Authenticate</h2>
      <div class="space-y-2">
        <Label for="email">Email</Label>
        <Input id="email" type="email" bind:value={email} placeholder="ada@example.test" data-testid="auth-email" />
      </div>
      <div class="space-y-2">
        <Label for="password">Password</Label>
        <Input id="password" type="password" bind:value={password} placeholder="Minimum 12 characters" data-testid="auth-password" />
      </div>
      <div class="flex gap-3">
        <Button type="button" onclick={handleSignUp} data-testid="btn-sign-up">Sign up</Button>
        <Button type="button" variant="secondary" onclick={handleSignIn} data-testid="btn-sign-in">Sign in</Button>
      </div>
    </Card>
  {:else}
    <Card class="space-y-3">
      <div class="flex items-center justify-between">
        <h2 class="text-lg font-semibold">Active session</h2>
        <Button type="button" variant="outline" size="sm" onclick={handleSignOut} data-testid="btn-sign-out">Sign out</Button>
      </div>
      <p class="text-sm">
        User ID: <code class="text-amber-300" data-testid="session-user-id">{session.user_id}</code>
      </p>
      <p class="text-sm">
        Tenant ID: <code class="text-stone-300">{session.tenant_id}</code>
      </p>
      {#if me}
        <p class="text-sm">Method: <Badge>{me.method}</Badge></p>
      {/if}
    </Card>

    <Card class="space-y-4">
      <h2 class="text-lg font-semibold">API keys</h2>
      {#if createdKey}
        <Alert>
          New key: <code class="break-all text-amber-300" data-testid="created-api-key">{createdKey}</code>
        </Alert>
      {/if}
      <div class="flex gap-2">
        <Input bind:value={scopes} placeholder="read:profile write:docs" data-testid="api-key-scopes" />
        <Button type="button" onclick={handleCreateKey} data-testid="btn-create-key">Create key</Button>
      </div>
      <ul class="space-y-2">
        {#each keys as key (key.id)}
          <li class="flex items-center justify-between rounded-md border border-stone-800 px-3 py-2 text-sm">
            <span>
              <code class="text-amber-300">{key.prefix}</code>
              <span class="text-stone-400"> ({key.scopes.join(', ')})</span>
            </span>
            <Button type="button" variant="destructive" size="sm" onclick={() => handleRevokeKey(key.id)} data-testid="btn-revoke-key">
              Revoke
            </Button>
          </li>
        {/each}
      </ul>
    </Card>
  {/if}
</main>
