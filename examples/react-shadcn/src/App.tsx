import { useEffect, useState } from 'react';
import { KeyRound, LogOut, ShieldCheck } from 'lucide-react';
import { Alert } from '@/components/ui/alert';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { authApi, type ApiKeyRow, type MeResponse, type SessionInfo } from '@/lib/api';

export default function App() {
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [scopes, setScopes] = useState('read:profile');
  const [session, setSession] = useState<SessionInfo | null>(null);
  const [me, setMe] = useState<MeResponse | null>(null);
  const [keys, setKeys] = useState<ApiKeyRow[]>([]);
  const [createdKey, setCreatedKey] = useState<string | null>(null);
  const [banner, setBanner] = useState<string>('');
  const [error, setError] = useState<string>('');
  const [tab, setTab] = useState('session');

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

  useEffect(() => {
    void refresh();
  }, []);

  async function handleSignUp() {
    setError('');
    setBanner('');
    try {
      await authApi.signUp(email, password);
      setBanner(`Signed up ${email}. Now sign in.`);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Sign up failed');
    }
  }

  async function handleSignIn() {
    setError('');
    setBanner('');
    try {
      await authApi.signIn(email, password);
      await refresh();
      setBanner(`Signed in as ${email}.`);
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
    if (!session) return;
    setError('');
    setBanner('');
    try {
      const parsedScopes = scopes
        .split(/[\s,]+/)
        .map((s) => s.trim())
        .filter(Boolean);
      const res = await authApi.createKey(session.user_id, parsedScopes);
      setCreatedKey(res.key);
      const verified = await authApi.verifyKeyWithMe(res.key);
      setBanner(`Issued API key verified via /api/me (${verified.method}).`);
      await refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to issue API key');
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
      setError(err instanceof Error ? err.message : 'Failed to revoke key');
    }
  }

  return (
    <main className="mx-auto flex min-h-screen max-w-2xl flex-col gap-6 px-4 py-10">
      <header className="flex items-center justify-between border-b border-stone-800 pb-4">
        <div className="flex items-center gap-3">
          <ShieldCheck className="h-6 w-6 text-amber-400" />
          <div>
            <h1 className="text-xl font-semibold tracking-tight">Vael Auth Workbench</h1>
            <p className="text-sm text-stone-400">React 19 + shadcn/ui + Tailwind v4</p>
          </div>
        </div>
        <Badge>{session ? 'Authenticated' : 'Signed out'}</Badge>
      </header>

      {banner && <Alert data-testid="status-banner">{banner}</Alert>}
      {error && (
        <Alert variant="destructive" data-testid="status-banner">
          {error}
        </Alert>
      )}

      {!session ? (
        <Card>
          <CardHeader>
            <CardTitle>Authenticate</CardTitle>
            <CardDescription>Create a user account or sign in with password credentials.</CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="space-y-2">
              <Label htmlFor="email">Email</Label>
              <Input
                id="email"
                type="email"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="ada@example.test"
                data-testid="auth-email"
              />
            </div>
            <div className="space-y-2">
              <Label htmlFor="password">Password</Label>
              <Input
                id="password"
                type="password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="Minimum 12 characters"
                data-testid="auth-password"
              />
            </div>
            <div className="flex gap-3">
              <Button type="button" onClick={handleSignUp} data-testid="btn-sign-up">
                Sign up
              </Button>
              <Button type="button" variant="secondary" onClick={handleSignIn} data-testid="btn-sign-in">
                Sign in
              </Button>
            </div>
          </CardContent>
        </Card>
      ) : (
        <Tabs value={tab} onValueChange={setTab} className="space-y-4">
          <div className="flex items-center justify-between">
            <TabsList>
              <TabsTrigger value="session" data-testid="tab-session">Session</TabsTrigger>
              <TabsTrigger value="keys" data-testid="tab-keys">API keys ({keys.length})</TabsTrigger>
            </TabsList>
            <Button type="button" variant="outline" size="sm" onClick={handleSignOut} data-testid="btn-sign-out">
              <LogOut className="h-4 w-4" />
              Sign out
            </Button>
          </div>

          <TabsContent value="session">
            <Card>
              <CardHeader>
                <CardTitle>Active session</CardTitle>
                <CardDescription>Verified via HTTP cookie and /api/me extractor.</CardDescription>
              </CardHeader>
              <CardContent className="space-y-2 text-sm">
                <p>
                  User ID: <code className="text-amber-300" data-testid="session-user-id">{session.user_id}</code>
                </p>
                <p>
                  Tenant ID: <code className="text-stone-300">{session.tenant_id}</code>
                </p>
                {me && (
                  <p>
                    Method: <Badge variant="secondary">{me.method}</Badge>
                  </p>
                )}
              </CardContent>
            </Card>
          </TabsContent>

          <TabsContent value="keys">
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <KeyRound className="h-4 w-4 text-amber-400" />
                  API keys
                </CardTitle>
                <CardDescription>Issue scoped API keys and revoke compromised keys.</CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                {createdKey && (
                  <Alert>
                    New key: <code className="break-all text-amber-300" data-testid="created-api-key">{createdKey}</code>
                  </Alert>
                )}
                <div className="flex gap-2">
                  <Input
                    value={scopes}
                    onChange={(e) => setScopes(e.target.value)}
                    placeholder="read:profile write:docs"
                    data-testid="api-key-scopes"
                  />
                  <Button type="button" onClick={handleCreateKey} data-testid="btn-create-key">
                    Create key
                  </Button>
                </div>
                <ul className="space-y-2">
                  {keys.map((key) => (
                    <li
                      key={key.id}
                      className="flex items-center justify-between rounded-md border border-stone-800 px-3 py-2 text-sm"
                    >
                      <span>
                        <code className="text-amber-300">{key.prefix}</code>{' '}
                        <span className="text-stone-400">({key.scopes.join(', ')})</span>
                      </span>
                      <Button
                        type="button"
                        variant="destructive"
                        size="sm"
                        onClick={() => handleRevokeKey(key.id)}
                        data-testid="btn-revoke-key"
                      >
                        Revoke
                      </Button>
                    </li>
                  ))}
                </ul>
              </CardContent>
            </Card>
          </TabsContent>
        </Tabs>
      )}
    </main>
  );
}
