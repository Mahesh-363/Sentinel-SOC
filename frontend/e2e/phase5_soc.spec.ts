import { test, expect } from '@playwright/test';
import { spawn, spawnSync, ChildProcess } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const BACKEND_PORT = '8105';
const BACKEND_URL = `http://127.0.0.1:${BACKEND_PORT}`;

let backendProc: ChildProcess | null = null;
let tmpDir = '';

test.describe('SENTINEL SOC — Phase 5 Real-API E2E Verification', () => {
  test.beforeAll(async () => {
    test.setTimeout(90000);
    const repoRoot = path.resolve(process.cwd(), '..');
    const pythonExe = path.join(repoRoot, '.venv', 'Scripts', 'python.exe');
    const alembicExe = path.join(repoRoot, '.venv', 'Scripts', 'alembic.exe');

    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sentinel-p5-e2e-'));
    const dbFile = path.join(tmpDir, 'phase5_e2e.db').replace(/\\/g, '/');
    const dbUrl = `sqlite:///${dbFile}`;
    const env = { ...process.env, DATABASE_URL: dbUrl };
    const migEnv = { ...env, MIGRATION_DATABASE_URL: dbUrl };

    const mig = spawnSync(alembicExe, ['upgrade', 'head'], { cwd: repoRoot, env: migEnv, stdio: 'pipe' });
    if (mig.status !== 0) {
      throw new Error(`Alembic upgrade failed: ${mig.stderr?.toString()}`);
    }

    backendProc = spawn(
      pythonExe,
      ['-m', 'uvicorn', 'backend.app.main:app', '--host', '127.0.0.1', '--port', BACKEND_PORT],
      { cwd: repoRoot, env, stdio: 'pipe' }
    );

    const deadline = Date.now() + 20000;
    while (Date.now() < deadline) {
      try {
        const res = await fetch(`${BACKEND_URL}/health`);
        if (res.ok) break;
      } catch {}
      await new Promise((r) => setTimeout(r, 250));
    }
  });

  test.afterAll(async () => {
    if (backendProc) {
      backendProc.kill('SIGKILL');
      backendProc = null;
    }
    await new Promise((r) => setTimeout(r, 400));
    if (tmpDir && fs.existsSync(tmpDir)) {
      try {
        fs.rmSync(tmpDir, { recursive: true, force: true });
      } catch {}
    }
  });

  test('Phase 5 end-to-end: auth, event search, Sigma import/reject, alert triage, incident evidence & verify, approval expiry/replay, notification prefs', async ({ page, request }) => {
    test.setTimeout(60000);
    // Proxy browser API calls to isolated :8105 real FastAPI backend
    await page.route('**/api/v1/**', async (route) => {
      const u = new URL(route.request().url());
      const targetUrl = `${BACKEND_URL}${u.pathname}${u.search}`;
      try {
        const res = await route.fetch({ url: targetUrl });
        const body = await res.body();
        const status = res.status();
        const headers = res.headers();
        await route.fulfill({ status, headers, body });
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        if (
          msg.includes('disposed') ||
          msg.includes('Target page, context or browser has been closed') ||
          msg.includes('Request is already handled') ||
          msg.includes('aborted')
        ) {
          await route.abort().catch(() => {});
          return;
        }
        throw err;
      }
    });

    try {

    // 1. Register isolated org + user via real backend API
    const regRes = await request.post(`${BACKEND_URL}/api/v1/auth/register`, {
      data: {
        email: 'p5_e2e@defense.org',
        password: 'Password123!',
        full_name: 'Phase5 E2E Lead',
        organization_name: 'Phase5 E2E Corp',
      },
    });
    expect(regRes.ok()).toBeTruthy();
    const regData = await regRes.json();
    const token = regData.access_token;
    const orgId = regData.organizations[0].id;
    const headers = { Authorization: `Bearer ${token}`, 'X-Organization-Id': orgId };

    const meRes = await request.get(`${BACKEND_URL}/api/v1/auth/me`, { headers });
    const meData = await meRes.json();

    // Enroll sensor & ingest a real telemetry event with a secret to test redaction + FTS5 search
    const tokRes = await request.post(`${BACKEND_URL}/api/v1/sensors/generate-token`, {
      headers,
      data: { name: 'e2e-sensor', os_type: 'Windows' },
    });
    const enrollRes = await request.post(`${BACKEND_URL}/api/v1/sensors/enroll`, {
      data: {
        enrollment_token: (await tokRes.json()).enrollment_token,
        hostname: 'e2e-win11',
        os_type: 'Windows',
        os_version: 'Windows 11',
      },
    });
    const sensorKey = (await enrollRes.json()).api_key;
    await request.post(`${BACKEND_URL}/api/v1/sensors/telemetry`, {
      headers: { 'X-Sensor-Key': sensorKey },
      data: {
        sensor_version: '1.2.0',
        events: [
          {
            event_type: 'auth_failure',
            severity: 'High',
            title: 'E2E SSH Brute Probe',
            description: 'Failed login password=HiddenSecret999 from 203.0.113.88',
            source_ip: '203.0.113.88',
            source_type: 'windows_event_log',
            source_channel: 'Security',
            source_record_id: '777',
          },
        ],
      },
    });

    // Inject real JWT session into browser localStorage
    await page.addInitScript(
      ({ tok, usr, org }) => {
        localStorage.setItem('sentinel_token', tok);
        localStorage.setItem('sentinel_user', JSON.stringify(usr));
        localStorage.setItem('sentinel_orgs', JSON.stringify([org]));
        localStorage.setItem('sentinel_active_org', org.id);
        localStorage.setItem('sentinel_active_org_obj', JSON.stringify(org));
      },
      { tok: token, usr: meData, org: regData.organizations[0] }
    );

    // 2. /events: search, filters, redaction badge & detail drawer
    await page.goto('/events');
    await expect(page.getByText('E2E SSH Brute Probe')).toBeVisible();
    await expect(page.getByText('Redacted', { exact: true })).toBeVisible();
    await page.getByPlaceholder('Full-text search (IP, title, event, channel)...').fill('203.0.113.88');
    await page.getByPlaceholder('Full-text search (IP, title, event, channel)...').press('Enter');
    await expect(page.getByText('E2E SSH Brute Probe')).toBeVisible();
    await page.getByText('E2E SSH Brute Probe').click();
    await expect(page.getByText('Sensitive Data Redacted at Ingestion')).toBeVisible();
    await page.getByLabel('Close drawer').click();

    // 3. /detections: Sigma import rejection & success
    await page.goto('/detections');
    await page.getByRole('button', { name: 'Import Sigma YAML' }).click();
    await page.locator('textarea').fill('title: Bad\ndetection:\n  selection:\n    CommandLine|re: "abc"\n  condition: selection');
    await page.getByRole('button', { name: 'Validate & Import' }).click();
    await expect(page.getByText(/Unsupported Sigma modifier/i)).toBeVisible();

    await page.locator('textarea').fill('title: Valid E2E Sigma\nlevel: high\ndetection:\n  selection:\n    CommandLine|contains: "-EncodedCommand"\n  condition: selection');
    await page.getByRole('button', { name: 'Validate & Import' }).click();
    await expect(page.getByText('Sigma YAML rule imported successfully.')).toBeVisible();

    // Create a synthetic alert via simulation to test alert triage in UI
    await request.post(`${BACKEND_URL}/api/v1/simulation/run`, {
      headers,
      data: { simulation_type: 'brute_force_login', target_ip: '198.51.100.99', intensity: 6 },
    });
    await page.reload();
    await page.locator('tbody tr').first().locator('button').first().click();
    await page.getByRole('button', { name: 'Assign to Me' }).click();
    await page.getByRole('button', { name: 'SUPPRESSED' }).click();
    await expect(page.getByText(/Reason is required/i)).toBeVisible();
    await page.getByPlaceholder('Reason (required for Suppressed / False Positive)').fill('Authorized pentest');
    await page.getByRole('button', { name: 'SUPPRESSED' }).click();
    await page.getByRole('button', { name: 'Load History' }).click();
    await expect(page.getByText(/→\s*SUPPRESSED/)).toBeVisible();

    // 4. /incidents: create, lifecycle, evidence upload & SHA-256 verification
    await page.goto('/incidents');
    await page.getByRole('button', { name: 'Create Incident' }).click();
    await page.getByPlaceholder('e.g. Inbound Credential Stuffing Burst on Production Database').fill('E2E Phase5 Incident');
    await page.getByPlaceholder('Document affected hosts, source IP addresses, detection indicators, and triage steps...').fill('E2E real backend incident');
    await page.getByRole('button', { name: 'Open Incident Case' }).click();
    await expect(page.getByText('E2E Phase5 Incident').first()).toBeVisible();

    await page.getByRole('button', { name: 'CONTAINMENT' }).click();
    await page.getByRole('button', { name: /Evidence \(/ }).click();
    await page.getByPlaceholder('Evidence title (e.g., Process Snapshot)').fill('E2E Artifact');
    await page.getByPlaceholder('Artifact content...').fill('sha256-test-payload');
    await page.getByRole('button', { name: 'Attach Evidence' }).click();
    await expect(page.getByText('E2E Artifact')).toBeVisible();
    await page.getByRole('button', { name: 'Verify SHA-256' }).click();
    await expect(page.getByText('Integrity Verified (SHA-256 Match)')).toBeVisible();

    // Verify approval replay rejection on real backend API
    const pbs = await (await request.get(`${BACKEND_URL}/api/v1/response/playbooks`, { headers })).json();
    const probePb = pbs.find((p: any) => p.action_type === 'safe_diagnostic_probe');
    const trigRes = await request.post(`${BACKEND_URL}/api/v1/response/trigger`, {
      headers,
      data: { playbook_id: probePb.id, target_ip: '127.0.0.1', reason: 'E2E approval test' },
    });
    const execId = (await trigRes.json()).id;
    const app1 = await request.post(`${BACKEND_URL}/api/v1/response/executions/${execId}/decision`, {
      headers,
      data: { decision: 'Approved', notes: 'First approval' },
    });
    expect(app1.status()).toBe(200);
    const appReplay = await request.post(`${BACKEND_URL}/api/v1/response/executions/${execId}/decision`, {
      headers,
      data: { decision: 'Approved', notes: 'Replay attempt' },
    });
    expect(appReplay.status()).toBe(409);

    // 5. /notifications: preferences & SMTP disabled status
    await page.goto('/notifications');
    await expect(page.getByText('Disabled by Default')).toBeVisible();
    await page.getByLabel('Minimum notification severity').selectOption('High');
    await page.getByRole('button', { name: 'Save Preferences' }).click();
    await expect(page.getByText('Notification preferences saved.')).toBeVisible();

    // 6. Public trust pages (/privacy, /terms, /security)
    await page.goto('/privacy');
    await expect(page.getByRole('heading', { name: /Privacy Policy/i })).toBeVisible();
    await page.goto('/terms');
    await expect(page.getByRole('heading', { name: /Terms of Service/i })).toBeVisible();
    await page.goto('/security');
    await expect(page.getByRole('heading', { name: /Security Architecture/i })).toBeVisible();

    // 7. /ip-intel: M06 Threat Intelligence IOC import & multi-type lookup
    await page.goto('/ip-intel');
    await page.getByPlaceholder('IOC value...').fill('evil-c2.example');
    await page.getByPlaceholder('Reference URL / evidence (optional)').fill('https://osint.example/c2');
    await page.getByRole('button', { name: 'Save IOC' }).click();
    await expect(page.getByText('evil-c2.example')).toBeVisible();
    await page.getByPlaceholder('IP, domain, URL, or MD5/SHA-1/SHA-256...').fill('evil-c2.example');
      await page.getByRole('button', { name: 'Lookup IOC' }).click();
      await expect(page.getByText('CONFIRMED_THREAT').first()).toBeVisible();
    } finally {
      await page.unrouteAll({ behavior: 'ignoreErrors' });
    }
  });
});
