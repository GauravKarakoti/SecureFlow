import { test, expect } from "@playwright/test";

test.describe("GitHub App Setup", () => {
  test("unauthenticated setup redirects to login", async ({ page }) => {
    // When no mock-session cookie is set, it is unauthenticated.
    await page.goto("/setup?installation_id=12345", { waitUntil: "domcontentloaded" });
    await expect(page).toHaveURL(/\/login/);
  });

  test("setup without installation_id renders setup diagnostics page with Check setup button", async ({
    page,
    context,
  }) => {
    // Authenticate as a user
    await context.addCookies([
      {
        name: "mock-session",
        value: "user",
        domain: "localhost",
        path: "/",
      },
    ]);

    await page.goto("/setup");
    await expect(page).toHaveURL(/\/setup/);
    await expect(page.getByTestId("check-setup-button")).toBeVisible();
    await expect(page.getByTestId("env-check-card")).toBeVisible();
    await expect(page.getByTestId("permissions-check-card")).toBeVisible();
    await expect(page.getByTestId("events-check-card")).toBeVisible();
  });

  test("setup with installation_id registers repo and redirects to dashboard", async ({
    page,
    context,
  }) => {
    // Authenticate as a user
    await context.addCookies([
      {
        name: "mock-session",
        value: "user",
        domain: "localhost",
        path: "/",
      },
    ]);

    await page.goto("/setup?installation_id=12345");
    // It should register repositories and redirect to dashboard
    await expect(page).toHaveURL(/\/dashboard/);
  });
});
