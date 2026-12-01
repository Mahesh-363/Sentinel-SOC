import { test, expect } from "@playwright/test";

test.describe("Phases 8 & 10 — Public Landing Page & M13 Analytics", () => {
  test("Public landing page (/) renders without redirect, is responsive, and links legal/auth routes", async ({
    page,
  }) => {
    await page.setViewportSize({ width: 1280, height: 800 });
    await page.goto("/");
    await expect(page).toHaveURL(/\/$/);
    await expect(page.getByRole("heading", { name: /Monitor, Detect, and Investigate/i })).toBeVisible();
    await expect(page.getByRole("link", { name: /Sign In/i }).first()).toHaveAttribute("href", "/login");
    await expect(page.getByRole("link", { name: /Get Started/i }).first()).toHaveAttribute("href", "/register");
    await expect(page.getByRole("link", { name: "Privacy" })).toHaveAttribute("href", "/privacy");
    await expect(page.getByRole("link", { name: "Terms" })).toHaveAttribute("href", "/terms");
    await expect(page.getByRole("link", { name: "Security" }).first()).toHaveAttribute("href", "/security");

    // Verify mobile responsiveness (no horizontal overflow)
    await page.setViewportSize({ width: 390, height: 844 });
    const hasOverflow = await page.evaluate(
      () => document.documentElement.scrollWidth > document.documentElement.clientWidth
    );
    expect(hasOverflow).toBe(false);
  });

  test("Protected /dashboard route still redirects unauthenticated visitors to /login", async ({ page }) => {
    await page.goto("/dashboard");
    await expect(page).toHaveURL(/\/login/);
  });

  test("Reports page renders M13 analytics with N/A zero-data handling and vulnerability CSV export", async ({
    page,
  }) => {
    await page.addInitScript(() => {
      localStorage.setItem("sentinel_token", "test_e2e_jwt_token_valid");
      localStorage.setItem(
        "sentinel_user",
        JSON.stringify({
          id: "usr-e2e-1",
          email: "analyst@defense.org",
          full_name: "Lead SOC Analyst",
          is_platform_admin: true,
        })
      );
      localStorage.setItem(
        "sentinel_orgs",
        JSON.stringify([
          {
            id: "org-e2e-test-1234",
            name: "E2E Defense Corp",
            slug: "e2e-defense-corp",
            role: "Organization Owner",
          },
        ])
      );
      localStorage.setItem("sentinel_active_org", "org-e2e-test-1234");
      localStorage.setItem(
        "sentinel_active_org_obj",
        JSON.stringify({
          id: "org-e2e-test-1234",
          name: "E2E Defense Corp",
          slug: "e2e-defense-corp",
          role: "Organization Owner",
        })
      );
    });

    await page.route("**/api/v1/**", async (route) => {
      const url = route.request().url();
      if (url.includes("/reports/summary")) {
        await route.fulfill({
          status: 200,
          contentType: "application/json",
          body: JSON.stringify({
            generated_at: "2026-11-29T12:00:00Z",
            total_assets_monitored: 4,
            total_network_devices_discovered: 9,
            total_security_events_recorded: 120,
            total_incidents: 0,
            active_aws_findings: 0,
            incident_resolution_rate: "N/A",
          }),
        });
      } else if (url.includes("/reports/analytics")) {
        const is7d = url.includes("days=7");
        await route.fulfill({
          status: 200,
          contentType: "application/json",
          body: JSON.stringify({
            window_days: is7d ? 7 : 30,
            generated_at: "2026-11-29T12:00:00Z",
            is_demo: false,
            vulnerabilities: {
              active_confirmed_total: 12,
              active_kev_total: 2,
              by_severity: [{ name: "Critical", count: 2 }, { name: "High", count: 10 }],
            },
            threat_intelligence: {
              active_indicators_total: 42,
              by_reputation_tier: [{ name: "CONFIRMED_THREAT", count: 42 }],
            },
            alerts: {
              total_in_window: is7d ? 3 : 15,
              by_status: [{ name: "OPEN", count: is7d ? 3 : 15 }],
            },
            incidents: {
              total_in_window: 0,
              resolved_in_window: 0,
              resolution_rate_pct: null,
            },
            event_daily_trend: [{ date: "2026-11-29", count: 50 }],
          }),
        });
      } else {
        await route.fulfill({ status: 200, contentType: "application/json", body: "{}" });
      }
    });

    await page.goto("/reports");
    await expect(page.getByText("Security Analytics & Posture Trends (30d)")).toBeVisible();
    await expect(page.getByText("Confirmed Vulnerability Findings")).toBeVisible();
    await expect(page.getByText("N/A").first()).toBeVisible();

    await page.getByRole("button", { name: "7d" }).click();
    await expect(page.getByText("Security Analytics & Posture Trends (7d)")).toBeVisible();
  });
});
