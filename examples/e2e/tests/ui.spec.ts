import { expect, test, type Page } from '@playwright/test';
import { spawn, type ChildProcess } from 'node:child_process';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';

const repoRoot = path.resolve(__dirname, '../../..');
const axumBin = process.env.AXUM_E2E_BIN ?? path.join(repoRoot, 'target/debug/vaelx-auth-e2e-axum');
const laravelBin = process.env.LARAVEL_E2E_BIN ?? path.join(repoRoot, 'target/debug/vaelx-auth-e2e-laravel');

async function freePort(): Promise<number> {
  return await new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.unref();
    srv.on('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      if (!addr || typeof addr === 'string') {
        srv.close(() => reject(new Error('unexpected address')));
        return;
      }
      const { port } = addr;
      srv.close(() => resolve(port));
    });
  });
}

async function waitForReady(url: string) {
  for (let i = 0; i < 60; i += 1) {
    try {
      const res = await fetch(`${url}/readyz`);
      if (res.ok) return;
    } catch {
      // Wait for process startup.
    }
    await new Promise((r) => setTimeout(r, 250));
  }
  throw new Error(`Timed out waiting for ${url}/readyz`);
}

async function withServer(
  binPath: string,
  staticRelDir: string,
  fn: (baseUrl: string) => Promise<void>,
) {
  if (!fs.existsSync(binPath)) {
    throw new Error(`Missing test server binary: ${binPath}`);
  }
  const port = await freePort();
  const bind = `127.0.0.1:${port}`;
  const staticDir = path.join(repoRoot, staticRelDir);
  const child: ChildProcess = spawn(binPath, ['--bind', bind, '--static-dir', staticDir], {
    stdio: 'ignore',
  });
  const baseUrl = `http://${bind}`;
  try {
    await waitForReady(baseUrl);
    await fn(baseUrl);
  } finally {
    child.kill('SIGTERM');
    await new Promise((r) => setTimeout(r, 150));
    if (!child.killed) child.kill('SIGKILL');
  }
}

async function exerciseAuthFlow(page: Page, baseUrl: string, hasTabs: boolean) {
  const email = `e2e-${Date.now()}-${Math.floor(Math.random() * 10000)}@example.test`;
  const password = 'CorrectHorseBatteryStaple1!';

  await page.goto(baseUrl, { waitUntil: 'networkidle' });

  await page.getByTestId('auth-email').fill(email);
  await page.getByTestId('auth-password').fill(password);
  await page.getByTestId('btn-sign-up').click();
  await expect(page.getByTestId('status-banner')).toContainText('Signed up');

  // Re-fill if HTMX swapped the form container cleanly.
  await page.getByTestId('auth-email').fill(email);
  await page.getByTestId('auth-password').fill(password);
  await page.getByTestId('btn-sign-in').click();

  await expect(page.getByTestId('session-user-id')).toBeVisible();

  if (hasTabs) {
    await page.getByTestId('tab-keys').click();
  }

  await page.getByTestId('api-key-scopes').fill('read:profile');
  await page.getByTestId('btn-create-key').click();
  await expect(page.getByTestId('created-api-key')).toContainText('vael_');
  await expect(page.getByTestId('btn-revoke-key').first()).toBeVisible();

  await page.getByTestId('btn-revoke-key').first().click();
  await expect(page.getByTestId('btn-revoke-key')).toHaveCount(0);

  await page.getByTestId('btn-sign-out').click();
  await expect(page.getByTestId('btn-sign-in')).toBeVisible();
}

const axumUis = [
  { name: 'react-shadcn', dir: 'examples/react-shadcn/dist', hasTabs: true },
  { name: 'svelte-shadcn', dir: 'examples/svelte-shadcn/dist', hasTabs: false },
  { name: 'vue', dir: 'examples/vue/dist', hasTabs: false },
  { name: 'solid', dir: 'examples/solid/dist', hasTabs: false },
  { name: 'htmx', dir: 'examples/htmx', hasTabs: false },
];

for (const ui of axumUis) {
  test(`Axum E2E UI flow: ${ui.name}`, async ({ page }) => {
    await withServer(axumBin, ui.dir, async (baseUrl) => {
      await exerciseAuthFlow(page, baseUrl, ui.hasTabs);
    });
  });
}

const laravelUis = [
  { name: 'react-shadcn', dir: 'examples/react-shadcn/dist', hasTabs: true },
  { name: 'htmx', dir: 'examples/htmx', hasTabs: false },
];

for (const ui of laravelUis) {
  test(`Laravel Rust E2E UI flow: ${ui.name}`, async ({ page }) => {
    await withServer(laravelBin, ui.dir, async (baseUrl) => {
      await exerciseAuthFlow(page, baseUrl, ui.hasTabs);
    });
  });
}
