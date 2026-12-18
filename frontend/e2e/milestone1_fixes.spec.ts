import { test, expect } from "@playwright/test";

test.describe("Milestone 1 UI & Deep-Link Regression", () => {
  test("public trust pages have no [OWNER:] placeholders or DRAFT banners", async ({ page }) => {
    for (const route of ["/", "/security", "/privacy", "/terms"]) {
      await page.goto(route);
      const bodyText = await page.locator("body").innerText();
      expect(bodyText).not.toContain("[OWNER:");
      expect(bodyText).not.toContain("⚠ DRAFT");
    }
  });

  test("deep-links /network?action=scan, /ip-intel?target=, and /sensors install URL work", async ({ page }) => {
    await page.addInitScript(() => {
      const header = btoa(JSON.stringify({ alg: "HS256", typ: "JWT" }));
      const payload = btoa(JSON.stringify({ sub: "u1", exp: Math.floor(Date.now() / 1000) + 3600 }));
      localStorage.setItem("sentinel_token", `${header}.${payload}.sig`);
      localStorage.setItem(
        "sentinel_user",
        JSON.stringify({ id: "u1", email: "m1@defense.org", full_name: "M1 Admin", must_change_password: false })
      );
      localStorage.setItem("sentinel_active_org", "org1");
      localStorage.setItem(
        "sentinel_orgs",
        JSON.stringify([{ id: "org1", name: "M1 Org", role: "Organization Owner", demo_mode_enabled: false }])
      );
      localStorage.setItem(
        "sentinel_active_org_obj",
        JSON.stringify({ id: "org1", name: "M1 Org", role: "Organization Owner", demo_mode_enabled: false })
      );
    });

    let investigatedIp: string | null = null;

    await page.route("**/api/v1/**", async (route) => {
      const url = route.request().url();
      if (url.includes("/notifications")) {
        return route.fulfill({ json: [] });
      }
      if (url.includes("/network/subnets") || url.includes("/network/devices") || url.includes("/network/integrations") || url.includes("/network/internet-status") || url.includes("/network/scan-consents") || url.includes("/network/scans") || url.includes("/posture/findings")) {
        return route.fulfill({ json: [] });
      }
      if (url.includes("/network/coverage")) {
        return route.fulfill({ json: { authorized_subnets: 0, discovered_devices: 0, authorized_devices: 0, unauthorized_devices: 0, online_devices: 0 } });
      }
      if (url.includes("/network/topology")) {
        return route.fulfill({ json: { nodes: [], edges: [] } });
      }
      if (url.includes("/sensors/generate-token")) {
        return route.fulfill({ json: { enrollment_token: "tok-m1-123" } });
      }
      if (url.includes("/sensors")) {
        return route.fulfill({ json: [] });
      }
      if (url.includes("/ip-intelligence/providers") || url.includes("/ip-intelligence/indicators")) {
        return route.fulfill({ json: [] });
      }
      if (url.includes("/ip-intelligence/investigate")) {
        const parsed = new URL(url);
        investigatedIp = parsed.searchParams.get("ip");
        return route.fulfill({
          json: {
            ip_address: investigatedIp,
            classification: "Public IPv4",
            reputation: "Clean",
            risk_score: 0,
            confidence: 80,
            timeline: [],
            grounding_breakdown: {},
            providers: [],
          },
        });
      }
      return route.fulfill({ json: {} });
    });

    // 1. /network?action=scan opens ScanConsentModal
    await page.goto("/network?action=scan");
    await expect(page.getByRole("heading", { name: /Authorize & Scan Local Network/i })).toBeVisible();

    // 2. /ip-intel?target=8.8.8.8 prefills input and triggers investigate
    await page.goto("/ip-intel?target=8.8.8.8");
    await expect.poll(() => investigatedIp).toBe("8.8.8.8");
    await expect(page.locator("input[value='8.8.8.8']")).toBeVisible();

    // 3. /sensors install modal uses configured serverBase (http://localhost:8000), not :3100
    await page.goto("/sensors");
    await page.getByRole("button", { name: /Generate Enrollment Token/i }).click();
    await page.locator("input[required]").first().fill("win-sensor-1");
    await page.getByRole("button", { name: /Generate Secure Token/i }).click();
    await expect(page.getByText(/--enroll tok-m1-123 --server http:\/\/localhost:8000/)).toBeVisible();
  });
});
