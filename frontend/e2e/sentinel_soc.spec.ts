import { test, expect } from '@playwright/test';

// Common helper to inject authenticated state into localStorage before navigating
const mockAuth = async (page: any) => {
  await page.route('**/api/v1/**', async (route: any) => {
    await route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify([]),
    });
  });
  await page.route('**/api/v1/demo-mode', async (route: any) => {
    await route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({ demo_mode: false }),
    });
  });
  await page.addInitScript(() => {
    localStorage.setItem('sentinel_token', 'test_e2e_jwt_token_valid');
    localStorage.setItem(
      'sentinel_user',
      JSON.stringify({
        id: 'usr-e2e-1',
        email: 'analyst@defense.org',
        full_name: 'Lead SOC Analyst',
        is_platform_admin: true,
      })
    );
    localStorage.setItem(
      'sentinel_orgs',
      JSON.stringify([
        {
          id: 'org-e2e-test-1234',
          name: 'E2E Defense Corp',
          slug: 'e2e-defense-corp',
          role: 'Organization Owner',
        },
      ])
    );
    localStorage.setItem('sentinel_active_org', 'org-e2e-test-1234');
    localStorage.setItem(
      'sentinel_active_org_obj',
      JSON.stringify({
        id: 'org-e2e-test-1234',
        name: 'E2E Defense Corp',
        slug: 'e2e-defense-corp',
        role: 'Organization Owner',
      })
    );
  });
};

test.describe('SENTINEL SOC — E2E Test Suite', () => {
  // 1. Login Page
  test('Login Page: Form submission and error state', async ({ page }) => {
    await page.route('**/api/v1/auth/login', async (route) => {
      await route.fulfill({
        status: 401,
        contentType: 'application/json',
        body: JSON.stringify({ detail: 'Invalid email or password' }),
      });
    });

    await page.goto('/login');
    await expect(page.getByText('AI-Assisted Security Operations Center Platform')).toBeVisible();

    await page.fill('input[type="email"]', 'analyst@defense.org');
    await page.fill('input[type="password"]', 'WrongPassword123!');
    await page.click('button[type="submit"]');

    // Inline error banner should be visible
    await expect(page.getByText('Invalid email or password')).toBeVisible();
  });

  // 2. Registration Page
  test('Registration Page: Form inputs and loading state', async ({ page }) => {
    await page.route('**/api/v1/auth/register', async (route) => {
      await new Promise((r) => setTimeout(r, 200));
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          access_token: 'fake_reg_token',
          organizations: [{ id: 'org-new', name: 'New Org' }],
        }),
      });
    });

    await page.goto('/register');
    await expect(page.getByRole('heading', { name: /Sentinel SOC Enrollment/i })).toBeVisible();

    await page.fill('input[placeholder*="Chief Security Officer"]', 'Security Analyst');
    await page.fill('input[placeholder*="cso@defense.org"]', 'newanalyst@defense.org');
    await page.fill('input[placeholder*="Enterprise Security Command"]', 'Defense Corp Global');
    await page.fill('input[placeholder*="••••••••••••"]', 'SecurePass123!');

    const submitBtn = page.getByRole('button', { name: /Establish Organization/i });
    await expect(submitBtn).toBeEnabled();
  });

  // 3. Dashboard Navigation & Metrics
  test('Dashboard: Navigation and Metrics Cards', async ({ page }) => {
    await mockAuth(page);

    await page.route('**/api/v1/dashboard/stats', async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          total_assets: 8,
          online_sensors: 5,
          offline_sensors: 3,
          total_events_24h: 1250,
          critical_high_alerts: 2,
          open_incidents: 1,
          network_devices_count: 14,
          aws_findings_count: 3,
          severity_distribution: { Critical: 1, High: 1, Medium: 4, Low: 10, Informational: 25 },
          event_trend_24h: [{ time: '12:00', events: 50 }],
          recent_suspicious_ips: [{ ip: '185.220.101.5', severity: 'High', rule: 'PORT_SCAN' }],
          recent_activity: [],
          sensor_health_summary: { Online: 5, Offline: 3, Pending: 0 },
          integration_health: {
            database: { status: 'ONLINE' },
            ai_provider: { status: 'HEALTHY' },
          },
        }),
      });
    });

    await page.goto('/dashboard');
    await expect(page.getByText('Security Operations Center Overview')).toBeVisible();
    await expect(page.getByText('Registered Assets')).toBeVisible();
    await expect(page.getByText('Active Sensors')).toBeVisible();
    await expect(page.getByText('Open Incidents')).toBeVisible();
    await expect(page.getByText('Events (24h)')).toBeVisible();
  });

  // 4. Asset Management
  test('Asset Management: Inventory Table and Filter Controls', async ({ page }) => {
    await mockAuth(page);

    await page.route('**/api/v1/assets*', async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify([
          {
            id: 'asset-1',
            hostname: 'win-dc-primary',
            os_family: 'Windows',
            os_version: 'Server 2022',
            asset_type: 'Server',
            private_ips: '["10.0.0.10"]',
            health_status: 'online',
            risk_level: 'Low',
            last_seen: new Date().toISOString(),
          },
        ]),
      });
    });

    await page.goto('/assets');
    await expect(page.getByText('Asset Inventory & Endpoint Management')).toBeVisible();
    await expect(page.getByText('win-dc-primary')).toBeVisible();
  });

  // 5. Sensor Management
  test('Sensor Management: Enrollment Token Generator and Health States', async ({ page }) => {
    await mockAuth(page);

    await page.route('**/api/v1/sensors*', async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify([
          {
            id: 'sensor-1',
            name: 'DC-Primary-Agent',
            os_type: 'Windows',
            version: '1.2.0',
            status: 'Online',
            last_heartbeat: new Date().toISOString(),
          },
        ]),
      });
    });

    await page.goto('/sensors');
    await expect(page.getByText('Sensor Management & Enrollment')).toBeVisible();
    await expect(page.getByText('DC-Primary-Agent')).toBeVisible();
    await expect(page.getByRole('button', { name: /Generate Enrollment Token/i })).toBeVisible();
  });

  // 6. IP Intelligence & Grounding Breakdown
  test('IP Investigation: 5-Tier Grounding, Timeline, and Verdicts', async ({ page }) => {
    await mockAuth(page);

    await page.route('**/api/v1/ip-intelligence/providers', async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify([
          { provider_name: 'AbuseIPDB', status: 'CONFIGURED', attribution: 'AbuseIPDB APIv2', requests_today: 5, daily_limit: 1000 },
          { provider_name: 'GreyNoise', status: 'CONFIGURED', attribution: 'GreyNoise Community', requests_today: 2, daily_limit: 500 },
        ]),
      });
    });

    await page.route('**/api/v1/ip-intelligence/investigations', async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify([]),
      });
    });

    await page.route('**/api/v1/ip-intelligence/investigate*', async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          ip_address: '185.220.101.5',
          ip_version: 'IPv4',
          classification: 'Public',
          is_routable: true,
          reputation: 'Malicious',
          asn: { asn: 'AS208323', org: 'Tor Exit Network', country: 'DE' },
          approximate_geolocation: { country: 'Germany', city: 'Frankfurt' },
          grounding: {
            directly_observed: { total_security_events: 4, total_network_connections: 12 },
            imported_threat_intel: {
              results: {
                AbuseIPDB: { reputation: 'Malicious', confidence: 100, attribution: 'AbuseIPDB APIv2' },
                GreyNoise: { reputation: 'Suspicious', confidence: 80, attribution: 'GreyNoise Community' },
              },
            },
            third_party_enrichment: { asn: 'AS208323', as_org: 'Tor Exit Network', country: 'Germany', city: 'Frankfurt' },
            inferred_information: { calculated_reputation: 'Malicious', confidence_score: 95 },
            unavailable_telemetry: ['DNS resolution logs', 'Encrypted TLS payloads'],
          },
          timeline: [
            { timestamp: new Date().toISOString(), event: 'Port Scan Detected', category: 'EVENT', details: 'Triggered PORT_SCAN' },
          ],
        }),
      });
    });

    await page.goto('/ip-intel');
    await expect(page.getByText('Advanced IP Investigation & Threat Feeds')).toBeVisible();

    await page.fill('input[placeholder*="185.220.101.5"]', '185.220.101.5');
    await page.click('button:has-text("Investigate IP")');

    await expect(page.getByText('Evidence Grounding Breakdown')).toBeVisible();
    await expect(page.getByRole('button', { name: 'Directly Observed' })).toBeVisible();
    await expect(page.getByRole('button', { name: 'Imported Intel' })).toBeVisible();
  });

  // 7. Network Intelligence & Topology
  test('Network Intelligence: Coverage Gauges and Topology View Switching', async ({ page }) => {
    await mockAuth(page);

    await page.route('**/api/v1/network/subnets', async (route) => {
      await route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify([]) });
    });
    await page.route('**/api/v1/network/devices', async (route) => {
      await route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify([]) });
    });
    await page.route('**/api/v1/network/integrations', async (route) => {
      await route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify([]) });
    });
    await page.route('**/api/v1/network/coverage', async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          total_subnets: 2,
          monitored_subnets: 2,
          subnet_coverage_percent: 100,
          total_devices: 6,
          monitored_devices_count: 4,
          device_sensor_coverage_percent: 66.7,
          authorized_devices_count: 5,
          unauthorized_devices_count: 1,
        }),
      });
    });
    await page.route('**/api/v1/network/topology', async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          observed_links: 1,
          inferred_links: 0,
          nodes: [
            { id: '192.168.1.1', label: 'Default Gateway', node_type: 'GATEWAY', status: 'Online', ip_address: '192.168.1.1' },
            { id: '192.168.1.50', label: 'Workstation-01', node_type: 'ASSET', is_monitored: true, ip_address: '192.168.1.50' },
          ],
          links: [
            { source: '192.168.1.50', target: '192.168.1.1', link_type: 'OBSERVED', discovered_via: 'ARP Cache' },
          ],
        }),
      });
    });

    await page.goto('/network');
    await expect(page.getByText('Network Intelligence & Topology')).toBeVisible();
    await expect(page.getByText('Subnet Coverage', { exact: true })).toBeVisible();
    await expect(page.getByText('Sensor Coverage', { exact: true })).toBeVisible();

    // Switch view to Interactive Topology Graph
    await page.click('button:has-text("Interactive Topology Graph")');
    await expect(page.getByText('Topological Observation Architecture:')).toBeVisible();
    await expect(page.getByText('Enrolled Endpoints & Neighbors')).toBeVisible();
    await expect(page.getByText('Workstation-01')).toBeVisible();
  });

  // 8. Detection Center & Parameter Tuning
  test('Detection Center: Catalog and Parameter Tuning Modal', async ({ page }) => {
    await mockAuth(page);

    await page.route('**/api/v1/detections/alerts*', async (route) => {
      await route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify([]) });
    });
    await page.route('**/api/v1/detections/correlations', async (route) => {
      await route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify([]) });
    });
    await page.route('**/api/v1/detections/rules', async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify([
          {
            id: 'rule-1',
            rule_code: 'AUTH_FAILED_BURST',
            name: 'Repeated Failed Login Attempts (Single Host)',
            category: 'Authentication',
            severity: 'High',
            is_enabled: true,
            threshold: 5,
            time_window_seconds: 300,
            is_correlation_rule: false,
          },
        ]),
      });
    });

    await page.goto('/detections');
    await expect(page.getByText('Detection Center & Threat Rules Engine')).toBeVisible();

    // Switch to Configured Rules tab
    await page.click('button:has-text("Configured Rules")');
    await expect(page.getByText('Repeated Failed Login Attempts (Single Host)')).toBeVisible();

    // Click tune button
    await page.click('button[title="Tune rule parameters"]');
    await expect(page.getByText('Tune Detection Rule Parameters')).toBeVisible();
    await expect(page.getByText('Trigger Threshold (Hit Count)')).toBeVisible();

    // Cancel modal
    await page.click('button:has-text("Cancel")');
  });

  // 9. Incident Management & CSV Export
  test('Incident Management: Master-Detail Triage and Timeline CSV Export', async ({ page }) => {
    await mockAuth(page);

    await page.route('**/api/v1/incidents*', async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify([
          {
            id: 'inc-01',
            title: 'Brute-Force SSH Attack on Bastion',
            severity: 'High',
            status: 'Investigating',
            created_at: new Date().toISOString(),
            description: 'Repeated authentication failures observed from 198.51.100.42',
            comments: [],
          },
        ]),
      });
    });

    await page.route('**/api/v1/incidents/inc-01/timeline', async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify([
          {
            id: 'entry-1',
            event_type: 'INCIDENT_CREATED',
            actor_type: 'SYSTEM',
            actor_name: 'Detection Engine',
            title: 'Incident Automatically Escalated',
            description: 'Escalated from high-severity alert',
            timestamp: new Date().toISOString(),
          },
        ]),
      });
    });

    await page.goto('/incidents');
    await expect(page.getByText('Incident Management & Case Response')).toBeVisible();
    await expect(page.getByRole('heading', { level: 3, name: 'Brute-Force SSH Attack on Bastion' })).toBeVisible();

    // Switch to Timeline tab
    await page.click('button:has-text("Chronological Timeline")');
    await expect(page.getByText('Download CSV')).toBeVisible();
  });

  // 10. AWS Cloud Security
  test('AWS Security: Zero-Cost Safety Notice and IAM Template Modal', async ({ page }) => {
    await mockAuth(page);

    await page.route('**/api/v1/aws/status', async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          provider: 'aws',
          connected_accounts_count: 0,
          total_findings: 0,
          simulation_fixtures_loaded: false,
          free_tier_enforced: true,
        }),
      });
    });
    await page.route('**/api/v1/aws/accounts', async (route) => {
      await route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify([]) });
    });
    await page.route('**/api/v1/aws/findings', async (route) => {
      await route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify([]) });
    });
    await page.route('**/api/v1/aws/resources', async (route) => {
      await route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify([]) });
    });
    await page.route('**/api/v1/aws/iam-policy-template', async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          policy_name: 'SentinelSOCReadOnlySecurityAuditPolicy',
          policy_json: {
            Version: '2012-10-17',
            Statement: [
              {
                Sid: 'SentinelReadOnlySecurityHubAndGuardDuty',
                Effect: 'Allow',
                Action: ['securityhub:GetFindings', 'guardduty:GetFindings'],
                Resource: '*',
              },
            ],
          },
        }),
      });
    });

    await page.goto('/aws-security');
    await expect(page.getByText('AWS Cloud Security & Findings')).toBeVisible();
    await expect(page.getByText('Zero Cost AWS Integration Architecture:')).toBeVisible();
    await expect(page.getByText('Load Zero-Cost Fixtures')).toBeVisible();

    // Open IAM Policy Template modal
    await page.click('button:has-text("IAM Policy Template")');
    await expect(page.getByText('Least-Privilege Read-Only IAM Policy')).toBeVisible();
    await page.click('button:has-text("Close")');
  });

  // 11. AI Security Analyst
  test('AI Security Analyst: Investigation Form and Advisory Briefing', async ({ page }) => {
    await mockAuth(page);

    await page.route('**/api/v1/ai-analyst/investigate', async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          provider: 'fallback',
          model: 'heuristic-rules-v1',
          analysis:
            '### 1. Observable Facts\nMultiple failed logins from 198.51.100.42.\n\n### 2. Threat Intel\nConfirmed SSH brute force IP.\n\n### 3. Hypotheses\nAttacker attempting credential stuffing.\n\n### 4. Recommendations\nIsolate host and block remote IP.\n\n### 5. Unknowns\nInternal packet capture not configured on subnet.',
          evidence_sources: ['SecurityEventLog', 'AbuseIPDB Feed'],
        }),
      });
    });

    await page.goto('/ai-analyst');
    await expect(page.getByText('Sentinel AI Security Analyst')).toBeVisible();
    await expect(page.getByText('Advisory AI • Human-in-the-Loop')).toBeVisible();

    // Execute an investigation
    await page.click('button:has-text("Execute Investigation")');
    await expect(page.getByText('Advisory Security Investigation Briefing')).toBeVisible();
  });

  // 12. AI Helpdesk & RAG
  test('AI Helpdesk: Conversation Chat and Documentation Context', async ({ page }) => {
    await mockAuth(page);

    await page.route('**/api/v1/ai-helpdesk/conversations', async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify([]),
      });
    });

    await page.goto('/ai-helpdesk');
    await expect(page.getByText('Sentinel AI Helpdesk & Troubleshooting Assistant')).toBeVisible();
    await expect(page.getByRole('button', { name: /New Conversation/i })).toBeVisible();
  });

  // 13. Reports & Compliance Exports
  test('Reports & Compliance Exports: Executive Stats and Download Buttons', async ({ page }) => {
    await mockAuth(page);

    await page.route('**/api/v1/reports/summary', async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          total_assets_monitored: 8,
          total_network_devices_discovered: 14,
          total_security_events_recorded: 2500,
          total_incidents: 3,
          resolved_incidents: 2,
          active_aws_findings: 1,
          incident_resolution_rate: '66.7%',
          generated_at: new Date().toISOString(),
        }),
      });
    });

    await page.goto('/reports');
    await expect(page.getByText('Security Reports & Compliance Exports')).toBeVisible();
    await expect(page.getByText('Incident Cases Ledger')).toBeVisible();
    await expect(page.getByText('Security Telemetry Events')).toBeVisible();
    await expect(page.getByText('Threat Intelligence Indicators')).toBeVisible();
    await expect(page.getByText('Network Inventory & Devices')).toBeVisible();
    await expect(page.getByText('AWS Cloud Security Findings')).toBeVisible();
  });

  // 14. Notifications Center
  test('Notifications Center: List Alerts and Mark Read', async ({ page }) => {
    await mockAuth(page);

    await page.route('**/api/v1/notifications', async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify([
          {
            id: 'notif-1',
            title: 'Critical Alert: Brute Force Detected',
            message: 'Multiple failed SSH attempts on bastion host',
            severity: 'Critical',
            is_read: false,
            created_at: new Date().toISOString(),
          },
        ]),
      });
    });

    await page.route('**/api/v1/notifications/mark-all-read', async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({ status: 'success' }),
      });
    });

    await page.goto('/notifications');
    await expect(page.getByText('Notifications & Security Broadcasts')).toBeVisible();
    await expect(page.getByText('Critical Alert: Brute Force Detected')).toBeVisible();
    await expect(page.getByRole('button', { name: /Mark All as Read/i })).toBeVisible();
  });

  // 15. Error State Handling
  test('Error State Handling: Graceful Alert on API 500 Failure', async ({ page }) => {
    await mockAuth(page);

    await page.route('**/api/v1/ip-intelligence/investigate*', async (route) => {
      await route.fulfill({
        status: 500,
        contentType: 'application/json',
        body: JSON.stringify({ detail: 'Internal Server Error in Intelligence Adapter' }),
      });
    });

    await page.route('**/api/v1/ip-intelligence/providers', async (route) => {
      await route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify([]) });
    });

    await page.route('**/api/v1/ip-intelligence/investigations', async (route) => {
      await route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify([]) });
    });

    await page.goto('/ip-intel');

    await page.fill('input[placeholder*="185.220.101.5"]', '1.1.1.1');
    await page.click('button:has-text("Investigate IP")');

    await expect(page.getByText('Internal Server Error in Intelligence Adapter')).toBeVisible();
  });

  // 16. Local MFA QR Code Enrollment & Client Secret Clearing
  test('Admin MFA QR Enrollment: Renders local QR canvas with zero external requests and clears state', async ({ page }) => {
    await mockAuth(page);
    const externalHosts: string[] = [];
    page.on('request', (req) => {
      const url = new URL(req.url());
      if (url.hostname !== 'localhost' && url.hostname !== '127.0.0.1') {
        externalHosts.push(url.hostname);
      }
    });

    const sampleSecret = 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP';
    await page.route('**/api/v1/admin/system-health', (r) => r.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ status: 'ok' }) }));
    await page.route('**/api/v1/admin/ai-quota', (r) => r.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ quota_status: 'HEALTHY', used_today: 0, daily_limit: 500 }) }));
    await page.route('**/api/v1/admin/users', (r) => r.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify([]) }));
    await page.route('**/api/v1/admin/integrations', (r) => r.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ integrations: [] }) }));
    await page.route('**/api/v1/admin/audit-logs', (r) => r.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify([]) }));
    await page.route('**/api/v1/demo-mode', (r) => r.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ demo_mode: false }) }));
    await page.route('**/api/v1/auth/sessions', (r) => r.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify([]) }));
    await page.route('**/api/v1/secrets', (r) => r.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify([]) }));
    await page.route('**/api/v1/organizations/invites', (r) => r.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify([]) }));
    await page.route('**/api/v1/auth/memberships', (r) => r.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify([{ organization_id: 'org-e2e-test-1234', organization_name: 'E2E Defense Corp', role: 'Owner' }]) }));

    let mfaEnabled = false;
    await page.route('**/api/v1/auth/me', (r) =>
      r.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          id: 'usr-e2e-1',
          email: 'analyst@defense.org',
          full_name: 'Lead SOC Analyst',
          is_active: true,
          is_platform_admin: true,
          mfa_enabled: mfaEnabled,
          backup_codes_remaining: mfaEnabled ? 6 : 0,
        }),
      })
    );
    await page.route('**/api/v1/auth/mfa/setup', (r) =>
      r.fulfill({
        status: 200,
        headers: { 'Cache-Control': 'no-store' },
        contentType: 'application/json',
        body: JSON.stringify({
          secret: sampleSecret,
          otpauth_uri: `otpauth://totp/SentinelSOC:analyst%40defense.org?secret=${sampleSecret}&issuer=Sentinel%20SOC`,
          expires_in_seconds: 600,
        }),
      })
    );
    await page.route('**/api/v1/auth/mfa/enable', (r) => {
      mfaEnabled = true;
      return r.fulfill({
        status: 200,
        headers: { 'Cache-Control': 'no-store' },
        contentType: 'application/json',
        body: JSON.stringify({
          status: 'success',
          mfa_enabled: true,
          backup_codes: ['AAAA-1111', 'BBBB-2222'],
          backup_codes_remaining: 2,
        }),
      });
    });

    await page.goto('/admin');
    await page.getByRole('button', { name: /Security, MFA & Vault/i }).click();
    await page.getByRole('button', { name: /Configure TOTP/i }).click();

    const qrCanvas = page.locator('canvas[aria-label="TOTP Authenticator QR Code"]');
    await expect(qrCanvas).toBeVisible();
    const box = await qrCanvas.boundingBox();
    expect(box && box.width >= 150 && box.height >= 150).toBeTruthy();
    await expect.poll(async () => {
      return await qrCanvas.evaluate((c: HTMLCanvasElement) => c.toDataURL().length);
    }).toBeGreaterThan(500);

    // Ensure no secret is leaked to URL or localStorage, and zero external QR requests occurred
    expect(page.url()).not.toContain(sampleSecret);
    expect(externalHosts).toEqual([]);
    const hasSecretInStorage = await page.evaluate((s) => JSON.stringify(localStorage).includes(s), sampleSecret);
    expect(hasSecretInStorage).toBe(false);

    await page.fill('input[placeholder*="6-digit code"]', '123456');
    await page.getByRole('button', { name: /Verify & Enable/i }).click();
    await expect(page.getByText('AAAA-1111')).toBeVisible();
    await expect(qrCanvas).not.toBeVisible();
  });

  // 17. Phase 2 Sensors & Host Posture Drawer
  test('Sensors & Host Posture: Stale status and Windows 11 Posture Drawer', async ({ page }) => {
    await mockAuth(page);

    await page.route('**/api/v1/demo-mode', (r) => r.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ demo_mode: false }) }));
    await page.route('**/api/v1/sensors', (r) =>
      r.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify([
          {
            id: 'sens-win-1',
            organization_id: 'org-e2e-test-1234',
            asset_id: 'asset-win-1',
            name: 'win11-endpoint-01',
            os_type: 'Windows',
            version: '2.0.0',
            status: 'Stale',
            capabilities: JSON.stringify({ defender: 'Available', bitlocker: 'requires administrator' }),
            last_heartbeat: new Date().toISOString(),
            created_at: new Date().toISOString(),
            update_available: false,
          },
        ]),
      })
    );
    await page.route('**/api/v1/posture/sensors/sens-win-1', (r) =>
      r.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          sensor_id: 'sens-win-1',
          asset_id: 'asset-win-1',
          snapshot: {
            id: 'snap-1',
            organization_id: 'org-e2e-test-1234',
            sensor_id: 'sens-win-1',
            asset_id: 'asset-win-1',
            os_platform: 'Windows',
            os_version: 'Windows 11',
            is_elevated: false,
            defender_status_json: JSON.stringify({ status: 'Enabled', realtime_protection_enabled: true, signature_age_days: 0 }),
            firewall_profiles_json: JSON.stringify({ status: 'All Enabled', profiles: [{ name: 'Domain', enabled: true }, { name: 'Private', enabled: true }, { name: 'Public', enabled: true }] }),
            bitlocker_status_json: JSON.stringify({ status: 'requires administrator', volumes: [] }),
            windows_update_json: JSON.stringify({ status: 'Up to Date Telemetry', latest_hotfix_id: 'KB5132056', latest_hotfix_date: '2026-11-23' }),
            local_admins_json: JSON.stringify({ status: '2 member(s)', members: [{ name: 'WORKSTATION-01\\OperatorUser' }] }),
            rdp_status_json: JSON.stringify({ status: 'Disabled', rdp_enabled: false, nla_enabled: true }),
            smb1_status_json: JSON.stringify({ status: 'Disabled', smb1_enabled: false }),
            listening_ports_json: JSON.stringify([{ ip: '127.0.0.1', port: 6379, protocol: 'TCP', pid: 4816, process_name: 'redis-server.exe' }]),
            installed_software_json: JSON.stringify([{ name: 'Git', version: '2.56.0.4', publisher: 'The Git Development Community' }]),
            capabilities_json: '{}',
            is_demo: false,
            collected_at: new Date().toISOString(),
          },
          findings: [
            {
              id: 'f-1',
              organization_id: 'org-e2e-test-1234',
              sensor_id: 'sens-win-1',
              asset_id: 'asset-win-1',
              category: 'host_posture',
              source_check: 'bitlocker',
              finding_fingerprint: 'win-bitlocker-requires-admin',
              title: 'BitLocker Status Requires Administrator',
              severity: 'Informational',
              status: 'requires_admin',
              evidence: 'Access denied at user level.',
              recommendation: 'Verify manually in Windows Settings.',
              is_demo: false,
              first_seen_at: new Date().toISOString(),
              detected_at: new Date().toISOString(),
            },
          ],
        }),
      })
    );

    await page.goto('/sensors');
    await expect(page.getByText('win11-endpoint-01')).toBeVisible();
    await expect(page.getByText('Stale')).toBeVisible();
    await page.getByRole('button', { name: /Posture & Config/i }).click();
    await expect(page.getByText('Standard User (Least Privilege)')).toBeVisible();
    await expect(page.getByText('KB5132056')).toBeVisible();
    await page.getByRole('button', { name: /Findings \(1\)/i }).click();
    await expect(page.getByText('BitLocker Status Requires Administrator')).toBeVisible();
  });

  // 18. User-Controlled Sensor Monitoring Controls (Start, Stop, and Remote Sensor Handling)
  test('Sensor Lifecycle: Start/Stop Monitoring via Local Controller and Remote Endpoint Distinction', async ({ page }) => {
    await mockAuth(page);

    let monStatus = 'Stopped';
    const hbIso = new Date().toISOString();
    const telIso = new Date().toISOString();

    await page.route('**/api/v1/demo-mode', (r) => r.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ demo_mode: false }) }));
    await page.route('**/api/v1/sensors', (r) =>
      r.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify([
          {
            id: 'sens-local-1',
            organization_id: 'org-e2e-test-1234',
            name: 'Local-Win11-PC',
            os_type: 'Windows',
            version: '2.0.0',
            status: monStatus === 'Running' ? 'Online' : 'Offline',
            monitoring_status: monStatus,
            monitoring_status_detail: monStatus === 'Running' ? 'Monitoring active' : 'Stopped by user',
            capabilities: JSON.stringify({ host_posture: 'Available' }),
            last_heartbeat: hbIso,
            last_telemetry_at: telIso,
            created_at: hbIso,
          },
          {
            id: 'sens-remote-2',
            organization_id: 'org-e2e-test-1234',
            name: 'Remote-Workstation-02',
            os_type: 'Windows',
            version: '2.0.0',
            status: 'Offline',
            monitoring_status: 'Stopped',
            monitoring_status_detail: 'Remote host',
            capabilities: JSON.stringify({ host_posture: 'Available' }),
            last_heartbeat: null,
            last_telemetry_at: null,
            created_at: hbIso,
          },
        ]),
      })
    );

    await page.route('**/api/v1/sensors/*/control-grant', async (route) => {
      const body = route.request().postDataJSON() || {};
      const url = route.request().url();
      const sid = url.includes('sens-local-1') ? 'sens-local-1' : 'sens-remote-2';
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          controller_url: 'http://127.0.0.1:7432',
          grant: { sensor_id: sid, action: body.action || 'status', exp: Math.floor(Date.now() / 1000) + 60, nonce: 'n-123456789012', signature: 'sig' },
        }),
      });
    });

    await page.route('http://127.0.0.1:7432/**', async (route) => {
      const hdr = route.request().headers()['x-sentinel-grant'] || '{}';
      const grant = JSON.parse(hdr);
      if (grant.sensor_id !== 'sens-local-1') {
        await route.fulfill({ status: 404, contentType: 'application/json', body: JSON.stringify({ local_host_match: false, error: 'Remote endpoint' }) });
        return;
      }
      const path = new URL(route.request().url()).pathname;
      if (path === '/start') monStatus = 'Running';
      if (path === '/stop') monStatus = 'Stopped';
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          local_host_match: true,
          sensor_id: 'sens-local-1',
          monitoring_status: monStatus,
          detail: monStatus === 'Running' ? 'Monitoring started explicitly by user.' : 'Monitoring stopped by user.',
          pid: monStatus === 'Running' ? 8844 : null,
          controller_running: true,
        }),
      });
    });

    await page.goto('/sensors');
    await expect(page.getByText('Local-Win11-PC')).toBeVisible();
    await expect(page.getByText('Local host controller ready')).toBeVisible();
    await expect(page.getByText('Remote endpoint (manage on host CLI)')).toBeVisible();

    const rows = page.locator('tbody tr');
    const localRow = rows.nth(0);
    const remoteRow = rows.nth(1);

    await expect(localRow.getByRole('button', { name: /Start Monitoring/i })).toBeEnabled();
    await expect(localRow.getByRole('button', { name: /Stop Monitoring/i })).toBeDisabled();
    await expect(remoteRow.getByRole('button', { name: /Start Monitoring/i })).toBeDisabled();

    await localRow.getByRole('button', { name: /Start Monitoring/i }).click();
    await expect(page.getByText(/Local-Win11-PC: Running/i)).toBeVisible();
    await expect(localRow.getByRole('button', { name: /Stop Monitoring/i })).toBeEnabled();

    await localRow.getByRole('button', { name: /Stop Monitoring/i }).click();
    await expect(page.getByText(/Local-Win11-PC: Stopped/i)).toBeVisible();
    await expect(localRow.getByRole('button', { name: /Start Monitoring/i })).toBeEnabled();
  });

  // 19. Phase 3 M03/M04 Network Inventory, Scan Consent, Guardrail Refusal, Device Drawer & Internet Context
  test('Phase 3 M03/M04: Consented LAN Scanning, Guardrails, Device Trust Drawer, and ISP Exposure', async ({ page }) => {
    await mockAuth(page);
    const nowIso = new Date().toISOString();
    let trustState = 'Unknown';
    const consentsList: any[] = [];
    const scansList: any[] = [];

    await page.route('**/api/v1/sensors', async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify([
          { id: 'sens-win11', name: 'Local-Win11-PC', status: 'Online', monitoring_status: 'Running', is_token_used: true },
        ]),
      });
    });
    await page.route('**/api/v1/network/subnets', async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify([
          { id: 'net-1', name: 'Home Wi-Fi', cidr: '192.168.50.0/24', network_type: 'Home Office', observation_source: 'Sensor discovery', gateway_ip: '192.168.50.1' },
        ]),
      });
    });
    await page.route('**/api/v1/network/devices/*/history', async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify([
          { id: 'h-1', device_id: 'dev-pi', event_type: 'IP_CHANGED', ip_address: '192.168.50.88', mac_address: 'D8:3A:DD:11:22:33', observed_at: nowIso },
        ]),
      });
    });
    await page.route('**/api/v1/network/devices/*', async (route) => {
      if (route.request().method() === 'PATCH') {
        const body = route.request().postDataJSON() || {};
        trustState = body.trust_status || 'Trusted';
        await route.fulfill({
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify({
            id: 'dev-pi',
            ip_address: '192.168.50.88',
            mac_address: 'D8:3A:DD:11:22:33',
            hostname: 'livingroom-pi',
            vendor: 'Raspberry Pi Trading Ltd',
            device_type: 'IoT',
            device_confidence: 82,
            classification_basis: JSON.stringify(['IEEE OUI: Raspberry Pi', 'mDNS _ssh._tcp']),
            open_ports_json: JSON.stringify([{ port: 23, service: 'Telnet' }]),
            discovery_method: 'ARP+MDNS+PORTS',
            is_authorized: trustState !== 'Untrusted',
            is_trusted: trustState === 'Trusted',
            trust_status: trustState,
            notes: body.notes || '',
            is_online: true,
            last_seen: nowIso,
          }),
        });
        return;
      }
      await route.continue();
    });
    await page.route('**/api/v1/network/devices', async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify([
          {
            id: 'dev-pi',
            ip_address: '192.168.50.88',
            mac_address: 'D8:3A:DD:11:22:33',
            hostname: 'livingroom-pi',
            vendor: 'Raspberry Pi Trading Ltd',
            device_type: 'IoT',
            device_confidence: 82,
            classification_basis: JSON.stringify(['IEEE OUI: Raspberry Pi', 'mDNS _ssh._tcp']),
            open_ports_json: JSON.stringify([{ port: 23, service: 'Telnet' }]),
            discovery_method: 'ARP+MDNS+PORTS',
            is_authorized: trustState === 'Trusted',
            is_trusted: trustState === 'Trusted',
            trust_status: trustState,
            is_online: true,
            last_seen: nowIso,
          },
          {
            id: 'dev-phone',
            ip_address: '192.168.50.61',
            mac_address: '02:AA:BB:CC:DD:EE',
            mac_is_randomized: true,
            hostname: 'mobile-client',
            vendor: null,
            device_type: 'Mobile',
            device_confidence: 45,
            discovery_method: 'ARP',
            is_authorized: false,
            is_trusted: false,
            trust_status: 'Unknown',
            is_online: true,
            last_seen: nowIso,
          },
        ]),
      });
    });
    await page.route('**/api/v1/network/coverage', async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          total_subnets: 1,
          monitored_subnets: 1,
          subnet_coverage_percent: 100,
          total_devices: 2,
          monitored_devices_count: 1,
          device_sensor_coverage_percent: 50,
          authorized_devices_count: trustState === 'Trusted' ? 1 : 0,
          unauthorized_devices_count: trustState === 'Trusted' ? 1 : 2,
        }),
      });
    });
    await page.route('**/api/v1/network/topology', async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({ nodes: [], links: [], observed_links: 2, inferred_links: 0 }),
      });
    });
    await page.route('**/api/v1/network/integrations', async (route) => {
      await route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify([]) });
    });
    await page.route('**/api/v1/network/internet-status', async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify([
          {
            id: 'ic-1',
            sensor_id: 'sens-win11',
            public_ip: '151.101.1.69',
            asn: 'AS54113',
            isp_org: 'Fastly Example ISP',
            approx_country: 'US',
            geo_disclaimer: 'Approximate regional allocation from public IP/ASN registry data only.',
            lookup_source: 'ipify + Team Cymru DNS',
            wifi_ssid: 'HomeSecNet',
            wifi_bssid_masked: 'aa:bb:cc:**:**:01',
            wifi_security: 'WPA2-Personal',
            wifi_signal_percent: 88,
            gateway_ip: '192.168.50.1',
            subnet_cidr: '192.168.50.0/24',
            hotspot_active: false,
            limits_note: 'BSSID masked; OS location services unused.',
            observed_at: nowIso,
          },
        ]),
      });
    });
    await page.route('**/api/v1/network/scan-consents', async (route) => {
      if (route.request().method() === 'POST') {
        const body = route.request().postDataJSON();
        if (String(body.cidr).startsWith('8.8.8.')) {
          await route.fulfill({
            status: 400,
            contentType: 'application/json',
            body: JSON.stringify({ detail: 'Refused scan target: subnet must fall inside RFC1918 private space.' }),
          });
          return;
        }
        const rec = {
          id: 'con-new',
          cidr: body.cidr,
          purpose: body.purpose,
          rate_limit_hosts_per_sec: body.rate_limit_hosts_per_sec,
          is_active: true,
          consented_by_email: 'owner@defense.org',
        };
        consentsList.push(rec);
        await route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(rec) });
        return;
      }
      await route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(consentsList) });
    });
    await page.route('**/api/v1/network/scans', async (route) => {
      if (route.request().method() === 'POST') {
        const body = route.request().postDataJSON();
        const run = {
          id: 'run-new',
          target_cidr: body.target_cidr,
          scan_mode: 'ARP+PING+MDNS+SSDP+PORTS',
          status: 'QUEUED',
          hosts_alive_count: 0,
          findings_count: 0,
          rate_limit_applied: body.rate_limit_hosts_per_sec || 15,
          created_at: nowIso,
        };
        scansList.push(run);
        await route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(run) });
        return;
      }
      await route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(scansList) });
    });
    await page.route('**/api/v1/posture/findings', async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify([
          {
            id: 'f-telnet',
            category: 'network_scan',
            severity: 'High',
            title: 'Unencrypted Telnet service exposed on LAN device (192.168.50.88:23)',
            description: 'Port 23 open on livingroom-pi.',
            recommendation: 'Disable Telnet.',
          },
        ]),
      });
    });

    await page.goto('/network');
    await expect(page.getByText('Internet Egress & Wireless Link Context')).toBeVisible();
    await expect(page.getByText('151.101.1.69')).toBeVisible();
    await expect(page.getByText(/Approximate regional allocation/i)).toBeVisible();
    await expect(page.getByText('Raspberry Pi Trading Ltd')).toBeVisible();
    await expect(page.getByText('Randomized Private MAC')).toBeVisible();

    // Open Device Drawer -> view IP_CHANGED history and Trust device
    await page.locator('button:has-text("Inspect")').first().click();
    await expect(page.getByText('IP_CHANGED')).toBeVisible();
    await page.click('button:has-text("Save Notes & Trust Policy")');
    await page.click('button[aria-label="Close device drawer"]');

    // Authorize & Scan Modal: verify public CIDR refusal, then valid private scan queue
    await page.click('button:has-text("Authorize & Scan LAN")');
    await page.fill('input[placeholder="192.168.1.0/24"]', '8.8.8.0/24');
    await page.getByLabel(/I confirm that I own/i).check();
    await page.click('button:has-text("Authorize & Run Safe Scan")');
    await expect(page.getByText(/RFC1918 private space/i)).toBeVisible();

    await page.fill('input[placeholder="192.168.1.0/24"]', '192.168.50.0/24');
    await page.click('button:has-text("Authorize & Run Safe Scan")');

    // Switch to Consents, Scans & Exposures tab and verify rendered consent + scan run + M04 finding
    await page.click('button:has-text("Consents, Scans & Exposures")');
    await expect(page.getByText('Unencrypted Telnet service exposed on LAN device')).toBeVisible();
    await expect(page.getByText('QUEUED', { exact: true })).toBeVisible();
  });

  // 20. Phase 4 M05 Vulnerability Assessment Dashboard, Stale Cache UX, Detail Drawer & Software Inventory
  test('Phase 4 M05: Vulnerability Assessment, Stale Cache Warning, Remediation Drawer & Software Inventory', async ({ page }) => {
    await mockAuth(page);
    const nowIso = new Date().toISOString();
    let remStatus = 'Open';

    await page.route('**/api/v1/demo-mode', (r) => r.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ demo_mode: false }) }));
    await page.route('**/api/v1/assets*', async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify([{ id: 'asset-1', hostname: 'WIN11-WORKSTATION', os_family: 'Windows' }]),
      });
    });
    await page.route('**/api/v1/vulnerabilities/overview', async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          is_demo: false,
          total_open_findings: 1,
          kev_count: 1,
          p1_count: 1,
          critical_count: 0,
          high_count: 1,
          medium_count: 0,
          low_count: 0,
          confirmed_count: 1,
          probable_count: 0,
          possible_fp_count: 0,
          outdated_software_count: 1,
          total_software_count: 2,
          stale_cache_warning: true,
          cvss_disclaimer: 'CVSS indicates inherent severity, not confirmed exploitability on this host.',
          sources: [
            {
              source_name: 'CISA_KEV',
              endpoint_url: 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json',
              rate_limit_rule: 'Conditional ETag caching',
              status: 'READY',
              cache_ttl_seconds: 21600,
              record_count: 1200,
              last_sync_at: nowIso,
              is_stale: false,
            },
            {
              source_name: 'NVD',
              endpoint_url: 'https://services.nvd.nist.gov/rest/json/cves/2.0',
              rate_limit_rule: '5 req / 30s (anonymous)',
              status: 'STALE',
              cache_ttl_seconds: 21600,
              record_count: 42,
              last_sync_at: nowIso,
              is_stale: true,
            },
          ],
          latest_scan: null,
        }),
      });
    });
    await page.route('**/api/v1/vulnerabilities/findings?*', async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify([
          {
            id: 'vf-1',
            organization_id: 'org-e2e-test-1234',
            asset_id: 'asset-1',
            asset_hostname: 'WIN11-WORKSTATION',
            vuln_key: 'CVE-2025-11111',
            component_key: 'git-scm:git',
            cve_id: 'CVE-2025-11111',
            finding_type: 'SOFTWARE_CVE',
            title: 'CVE-2025-11111: Git 2.56.1',
            description: 'Installed version 2.56.1 falls within affected range <2.57.0.',
            cvss_score: 8.1,
            severity: 'High',
            is_kev: true,
            affected_product: 'Git',
            installed_version: '2.56.1',
            affected_version_range: '<2.57.0',
            fixed_version: '2.57.0',
            match_confidence: 92,
            match_classification: 'CONFIRMED',
            exposure_level: 'NOT_NETWORK_FACING',
            priority_score: 521,
            priority_rank: 'P1',
            data_source: 'NVD',
            remediation_status: remStatus,
            is_fixed: false,
            persisting_scans_count: 1,
            first_seen_at: nowIso,
            last_seen_at: nowIso,
            is_demo: false,
          },
        ]),
      });
    });
    await page.route('**/api/v1/vulnerabilities/findings/vf-1', async (route) => {
      if (route.request().method() === 'PATCH') {
        const body = route.request().postDataJSON();
        remStatus = body.remediation_status || 'Mitigated';
        await route.fulfill({
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify({ id: 'vf-1', remediation_status: remStatus }),
        });
        return;
      }
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          id: 'vf-1',
          organization_id: 'org-e2e-test-1234',
          asset_id: 'asset-1',
          asset_hostname: 'WIN11-WORKSTATION',
          vuln_key: 'CVE-2025-11111',
          component_key: 'git-scm:git',
          cve_id: 'CVE-2025-11111',
          finding_type: 'SOFTWARE_CVE',
          title: 'CVE-2025-11111: Git 2.56.1',
          description: 'Installed version 2.56.1 falls within affected range <2.57.0.',
          cvss_score: 8.1,
          severity: 'High',
          is_kev: true,
          affected_product: 'Git',
          installed_version: '2.56.1',
          affected_version_range: '<2.57.0',
          fixed_version: '2.57.0',
          match_confidence: 92,
          match_classification: 'CONFIRMED',
          exposure_level: 'NOT_NETWORK_FACING',
          priority_score: 521,
          priority_rank: 'P1',
          data_source: 'NVD',
          remediation_steps: [
            {
              step: 1,
              action: 'Upgrade Git from 2.56.1 to version 2.57.0 or later using the official vendor installer.',
              source: 'NVD',
              disruptive_warning: true,
              warning_detail: 'Upgrading runtime software may restart active processes.',
              advisory_url: 'https://git-scm.com/',
            },
          ],
          advisory_urls: ['https://git-scm.com/'],
          remediation_status: remStatus,
          remediation_notes: '',
          is_fixed: false,
          persisting_scans_count: 1,
          first_seen_at: nowIso,
          last_seen_at: nowIso,
          is_demo: false,
          history: [{ id: 'h-1', event_type: 'NEW', recorded_at: nowIso }],
        }),
      });
    });
    await page.route('**/api/v1/vulnerabilities/scans', async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify([
          {
            id: 'scan-1',
            scan_mode: 'OFFLINE_CACHE_ONLY',
            status: 'COMPLETED',
            software_checked_count: 2,
            services_checked_count: 1,
            total_findings: 1,
            new_findings_count: 1,
            fixed_findings_count: 0,
            persisting_findings_count: 0,
            created_at: nowIso,
          },
        ]),
      });
    });
    await page.route('**/api/v1/vulnerabilities/assets/asset-1', async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          asset_id: 'asset-1',
          hostname: 'WIN11-WORKSTATION',
          risk_score: 70,
          risk_level: 'High',
          installed_software: [
            {
              id: 'sw-1',
              asset_id: 'asset-1',
              normalized_product: 'Git',
              normalized_vendor: 'Git',
              normalized_version: '2.56.1',
              is_browser_webapp_shim: false,
              outdated_status: 'OUTDATED',
              latest_known_version: '2.57.0',
              outdated_reason: 'Installed 2.56.1 is older than verified 2.57.0 (NVD).',
            },
            {
              id: 'sw-2',
              asset_id: 'asset-1',
              normalized_product: 'GitHub',
              normalized_vendor: 'Google\\Chrome',
              normalized_version: '1.0',
              is_browser_webapp_shim: true,
              outdated_status: 'UNKNOWN_NO_RELIABLE_SOURCE',
              latest_known_version: null,
              outdated_reason: 'Browser web-app shim; version tracking not applicable.',
            },
          ],
          findings: [],
        }),
      });
    });

    await page.goto('/vulnerabilities');
    await expect(page.getByText('Vulnerability Assessment (M05)')).toBeVisible();
    await expect(page.getByText(/One or more local vulnerability feeds are stale/i)).toBeVisible();
    await expect(page.getByText('CVE-2025-11111: Git 2.56.1')).toBeVisible();

    // Open Detail Drawer -> verify CVSS disclaimer, disruptive warning, and update remediation status
    await page.getByText('CVE-2025-11111: Git 2.56.1').click();
    await expect(page.getByText(/CVSS indicates inherent severity, not confirmed exploitability/i)).toBeVisible();
    await expect(page.getByText(/Upgrading runtime software may restart active processes/i)).toBeVisible();
    await page.selectOption('select[aria-label="Remediation Status"]', 'Mitigated');
    await page.click('button:has-text("Save Remediation Status")');
    await page.click('button[aria-label="Close detail drawer"]');

    // Switch to Asset Software Inventory tab -> verify PWA shim exclusion note
    await page.click('button:has-text("Asset Software Inventory")');
    await expect(page.getByText(/Browser PWA Shim \(excluded from CVE matching\)/i)).toBeVisible();

    // Switch to Scan History & Feeds tab -> verify CISA_KEV & NVD cards
    await page.click('button:has-text("Scan History & Feeds")');
    await expect(page.getByText('OFFLINE_CACHE_ONLY')).toBeVisible();
  });
});
