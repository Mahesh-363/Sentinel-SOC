import { test, expect } from "@playwright/test";

test.describe("Auth Lifecycle & Static Icon Route Verification", () => {
  test("Icon and favicon routes return HTTP 200 without conflicts", async ({ request }) => {
    for (const path of ["/favicon.ico", "/icon.svg", "/icon.png"]) {
      const res = await request.get(path);
      expect(res.status(), `Expected 200 for ${path}`).toBe(200);
    }
  });

  test("401 Invalid or expired token on dashboard clears localStorage and redirects to /login", async ({
    page,
  }) => {
    await page.addInitScript(() => {
      localStorage.setItem("sentinel_token", "stale_invalid_token_value");
      localStorage.setItem(
        "sentinel_user",
        JSON.stringify({
          id: "u-stale",
          email: "stale@defense.org",
          full_name: "Stale Analyst",
        })
      );
      localStorage.setItem(
        "sentinel_orgs",
        JSON.stringify([{ id: "org-1", name: "Alpha Org", slug: "alpha", role: "Owner" }])
      );
      localStorage.setItem("sentinel_active_org", "org-1");
      localStorage.setItem(
        "sentinel_active_org_obj",
        JSON.stringify({ id: "org-1", name: "Alpha Org", slug: "alpha", role: "Owner" })
      );
    });

    await page.route("**/api/v1/**", async (route) => {
      await route.fulfill({
        status: 401,
        contentType: "application/json",
        body: JSON.stringify({ detail: "Invalid or expired token" }),
      });
    });

    await page.goto("/dashboard");
    await expect(page).toHaveURL(/\/login/);
    await expect(page.getByText(/session expired or was revoked/i)).toBeVisible();

    const remainingToken = await page.evaluate(() => localStorage.getItem("sentinel_token"));
    expect(remainingToken).toBeNull();
  });
});
