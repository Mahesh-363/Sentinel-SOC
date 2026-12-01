import { test, expect } from '@playwright/test';

test.describe('Public No-Account Demo Acceptance Suite', () => {
  test('Two independent anonymous browser sessions can explore /demo on desktop and mobile without accounts', async ({ browser }) => {
    const mockOverview = {
      organization_name: 'Sentinel Public Demo Lab',
      is_demo: true,
      read_only: true,
      kpis: { assets: 3, security_events: 3, open_vulnerabilities: 2, detection_alerts: 2, active_incidents: 1, threat_indicators: 2 },
      disabled_operations: [
        { action: 'network_scan', label: 'Network Scanning', reason: 'Active LAN/port scanning is disabled in the public read-only demo.' },
        { action: 'sensor_enroll', label: 'Sensor Enrollment & Commands', reason: 'Enrolling endpoints is disabled in the public demo.' },
      ],
    };

    const installDemoRoutes = async (context: any) => {
      await context.route('**/api/v1/public-demo/overview', (r: any) => r.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(mockOverview) }));
      await context.route('**/api/v1/public-demo/assets*', (r: any) => r.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify([{ id: 'a1', hostname: 'demo-edge-web01', os_version: 'Ubuntu 24.04 LTS', private_ips: '["192.168.10.20"]', risk_level: 'High', risk_score: 74, is_demo: true }]) }));
      await context.route('**/api/v1/public-demo/network*', (r: any) => r.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ is_demo: true, networks: [], devices: [{ id: 'd1', ip_address: '192.168.10.199', hostname: 'demo-unknown-iot', vendor: 'Unverified Lab Device', device_type: 'IoT', trust_status: 'Unknown' }] }) }));
      await context.route('**/api/v1/public-demo/events*', (r: any) => r.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify([{ id: 'e1', severity: 'High', title: '[DEMO] Repeated SSH Failed Logins (root)', description: 'Simulated attempts', source_ip: '198.51.100.42', timestamp: new Date().toISOString() }]) }));
      await context.route('**/api/v1/public-demo/vulnerabilities*', (r: any) => r.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify([{ id: 'v1', title: '[DEMO] OpenSSH Server Signal Handler Race Condition', description: 'Sample CVE', cvss_score: 8.1, severity: 'High', priority_tier: 'P1', affected_product: 'openssh-server', installed_version: '8.9p1', fixed_version: '9.8p1' }]) }));
      await context.route('**/api/v1/public-demo/threat-intel*', (r: any) => r.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify([{ id: 't1', indicator_value: '198.51.100.42', reputation_tier: 'CONFIRMED_THREAT', confidence: 90, threat_type: 'Brute Force', description: 'RFC 5737 sample' }]) }));
      await context.route('**/api/v1/public-demo/detections*', (r: any) => r.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify([{ id: 'dt1', title: '[DEMO] SSH Brute-Force Burst', description: '24 failed attempts', confidence: 92, status: 'OPEN' }]) }));
      await context.route('**/api/v1/public-demo/incidents*', (r: any) => r.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify([{ id: 'i1', title: '[DEMO] Coordinated SSH Brute Force', description: 'Sample incident', severity: 'High', status: 'Investigating' }]) }));
      await context.route('**/api/v1/public-demo/aws*', (r: any) => r.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ is_demo: true, findings: [{ id: 'af1', service: 'S3', finding_type: 'S3Bucket/PublicAccessBlockDisabled', description: '[DEMO] Sample S3 finding', remediation_guidance: 'Enable BPA' }], resources: [] }) }));
      await context.route('**/api/v1/public-demo/ai-briefing', (r: any) => r.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ target: 'Incident: [DEMO] Coordinated SSH Brute Force', verified_facts: ['24 failed SSH attempts from 198.51.100.42'], recommendations: ['Restrict SSH port 22'] }) }));
    };

    // Visitor A: Desktop
    const ctxA = await browser.newContext({ viewport: { width: 1280, height: 800 } });
    await installDemoRoutes(ctxA);
    const pageA = await ctxA.newPage();
    await pageA.goto('/');
    await expect(pageA.getByRole('link', { name: 'Explore Live Demo' }).first()).toBeVisible();
    await pageA.getByRole('link', { name: 'Explore Live Demo' }).first().click();
    await expect(pageA).toHaveURL(/\/demo$/);
    await expect(pageA.getByTestId('public-demo-banner')).toBeVisible();
    await expect(pageA.getByText('PUBLIC DEMO MODE (READ-ONLY)')).toBeVisible();

    // Disabled operation shows explanation modal
    await pageA.getByRole('button', { name: 'Network Scanning' }).click();
    await expect(pageA.getByText('Network Scanning — Disabled in Public Demo')).toBeVisible();
    await pageA.getByRole('button', { name: 'Understood' }).click();

    // Explore tabs
    await pageA.getByRole('button', { name: 'Assets & Network' }).click();
    await expect(pageA.getByText('demo-edge-web01')).toBeVisible();
    await pageA.getByRole('button', { name: 'AI Copilot' }).click();
    await expect(pageA.getByText('DEMO AI BRIEFING')).toBeVisible();
    await ctxA.close();

    // Visitor B: Mobile
    const ctxB = await browser.newContext({ viewport: { width: 390, height: 844 } });
    await installDemoRoutes(ctxB);
    const pageB = await ctxB.newPage();
    await pageB.goto('/demo');
    await expect(pageB.getByTestId('public-demo-banner')).toBeVisible();
    await pageB.getByRole('button', { name: 'Threat Intel' }).click();
    await expect(pageB.getByText('198.51.100.42')).toBeVisible();
    await ctxB.close();
  });
});
