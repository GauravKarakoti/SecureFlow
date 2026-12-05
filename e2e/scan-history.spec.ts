import { expect, test } from "./fixtures";

test.describe("Scan History dashboard (#2405)", () => {
  test("loads the Scan History page and renders repository and status filters", async ({
    page,
  }) => {
    await page.goto("/dashboard/scans");

    await expect(page).toHaveURL(/\/dashboard\/scans/);
    await expect(page.getByRole("heading", { level: 1, name: /scan history/i })).toBeVisible();
    await expect(page.getByLabel("Filter by repository")).toBeVisible();
    await expect(page.getByLabel("Filter by status")).toBeVisible();

    await page.getByLabel("Filter by status").selectOption("FAILED");
    await expect(page).toHaveURL(/status=FAILED/);
  });
});
