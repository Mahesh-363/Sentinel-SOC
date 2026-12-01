import { test, expect } from "@playwright/test";

test.describe("Phase 12 V2 UI Enhancements Verification", () => {
  test("Dark/Light theme toggles and persists across reload", async ({ page }) => {
    await page.goto("/");
    const html = page.locator("html");
    await expect(html).toHaveClass(/dark/);

    await page.getByTestId("theme-toggle").click();
    await expect(html).toHaveClass(/light/);

    const saved = await page.evaluate(() => localStorage.getItem("sentinel_theme"));
    expect(saved).toBe("light");

    await page.reload();
    await expect(html).toHaveClass(/light/);

    // Switch back to dark
    await page.getByTestId("theme-toggle").click();
    await expect(html).toHaveClass(/dark/);
  });

  test("Global Intelligent Search (Ctrl+K), Quick Scan launcher, and Role-Aware Sidebar work safely", async ({
    page,
  }) => {
    await page.route("**/api/v1/**", (r) => {
      const url = r.request().url();
      if (url.includes("/demo-mode")) {
        return r.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ demo_mode: false }) });
      }
      if (url.includes("/assets")) {
        return r.fulfill({
          status: 200,
          contentType: "application/json",
          body: JSON.stringify([{ id: "a1", hostname: "prod-gateway-01", os_version: "Ubuntu 24.04", risk_level: "Low" }]),
        });
      }
      if (url.includes("/dashboard/stats")) {
        return r.fulfill({
          status: 200,
          contentType: "application/json",
          body: JSON.stringify({
            total_assets: 1,
            online_sensors: 1,
            offline_sensors: 0,
            total_events_24h: 10,
            critical_high_alerts: 0,
            open_incidents: 0,
            network_devices_count: 2,
          }),
        });
      }
      return r.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify([]) });
    });

    await page.addInitScript(() => {
      localStorage.setItem("sentinel_token", "v2_e2e_token");
      localStorage.setItem("sentinel_user", JSON.stringify({ id: "u1", email: "viewer@org.local", full_name: "Viewer User", is_platform_admin: false }));
      localStorage.setItem("sentinel_orgs", JSON.stringify([{ id: "o1", name: "Alpha Org", slug: "alpha", role: "Viewer" }]));
      localStorage.setItem("sentinel_active_org", "o1");
      localStorage.setItem("sentinel_active_org_obj", JSON.stringify({ id: "o1", name: "Alpha Org", slug: "alpha", role: "Viewer" }));
    });

    await page.goto("/dashboard");

    // Role-aware sidebar shows Role lock badge for Viewer on Administration
    await expect(page.getByText("Administration")).toBeVisible();
    await expect(page.getByText("Role").first()).toBeVisible();

    // Quick Scan launcher opens without auto-running any scan
    await page.getByTestId("quick-scan-trigger").click();
    await expect(page.getByText("Consented LAN Scan (M04)")).toBeVisible();
    await expect(page.getByText("Requires explicit RFC1918 ScanConsent")).toBeVisible();

    // Global Intelligent Search opens with Ctrl+K and finds tenant-scoped asset
    await page.keyboard.press("Escape");
    await page.keyboard.press("Control+k");
    const dialog = page.getByRole("dialog", { name: "Global Intelligent Search" });
    await expect(dialog).toBeVisible();
    await dialog.locator("input").fill("prod-gateway");
    await expect(dialog.getByText("prod-gateway-01")).toBeVisible();

    // Escape closes dialog
    await page.keyboard.press("Escape");
    await expect(dialog).toBeHidden();
  });
});
