import { Page } from "@playwright/test";
import { test, expect } from "../../e2e/fixtures";

const BREAKPOINTS = [
  { name: "360px", width: 360, height: 640 },
  { name: "390px", width: 390, height: 844 },
  { name: "768px", width: 768, height: 1024 },
] as const;

async function assertNoHorizontalOverflow(page: Page) {
  const { scrollWidth, viewportWidth } = await page.evaluate(() => ({
    scrollWidth: document.documentElement.scrollWidth,
    viewportWidth: window.innerWidth,
  }));
  expect(scrollWidth).toBeLessThanOrEqual(viewportWidth);
}

async function assertMinTouchHeight(locator: ReturnType<Page["locator"]>, minHeight = 44) {
  if (
    (await locator.count()) > 0 &&
    (await locator
      .first()
      .isVisible()
      .catch(() => false))
  ) {
    const box = await locator.first().boundingBox();
    if (box) {
      expect(box.height).toBeGreaterThanOrEqual(minHeight);
    }
  }
}

test.describe("Mobile & Tablet Responsive Viewport E2E Tests (#2410)", () => {
  test.describe("Collapsible mobile navigation drawer (360px)", () => {
    test.use({ viewport: { width: 360, height: 640 } });

    test("sidebar collapses into accessible drawer and links meet 44px touch targets", async ({
      page,
    }) => {
      await page.goto("/dashboard");
      await page.waitForLoadState("domcontentloaded");
      await assertNoHorizontalOverflow(page);

      const menuBtn = page.getByTestId("mobile-menu-button");
      await expect(menuBtn).toBeVisible();
      const menuBox = await menuBtn.boundingBox();
      expect(menuBox).not.toBeNull();
      expect(menuBox!.width).toBeGreaterThanOrEqual(44);
      expect(menuBox!.height).toBeGreaterThanOrEqual(44);

      const drawer = page.getByTestId("mobile-drawer");
      await expect(drawer).toHaveAttribute("aria-hidden", "true");

      await menuBtn.click();
      await expect(drawer).toHaveAttribute("aria-hidden", "false");
      await assertNoHorizontalOverflow(page);

      const drawerFindingsLink = drawer.getByRole("link", { name: "Breach Attempts" });
      await expect(drawerFindingsLink).toBeVisible();
      const linkBox = await drawerFindingsLink.boundingBox();
      expect(linkBox).not.toBeNull();
      expect(linkBox!.height).toBeGreaterThanOrEqual(44);

      const closeBtn = drawer.getByRole("button", { name: "Close menu" });
      const closeBox = await closeBtn.boundingBox();
      expect(closeBox).not.toBeNull();
      expect(closeBox!.width).toBeGreaterThanOrEqual(44);
      expect(closeBox!.height).toBeGreaterThanOrEqual(44);

      await closeBtn.click();
      await expect(drawer).toHaveAttribute("aria-hidden", "true");
    });
  });

  for (const bp of BREAKPOINTS) {
    test.describe(`Dashboard pages at ${bp.name} (${bp.width}x${bp.height})`, () => {
      test.use({ viewport: { width: bp.width, height: bp.height } });

      test(`Mission Control renders without horizontal overflow and meets touch targets at ${bp.name}`, async ({
        page,
      }) => {
        await page.goto("/dashboard");
        await page.waitForLoadState("domcontentloaded");

        await expect(page.getByRole("heading", { name: /Risk Overview/i })).toBeVisible();
        await assertNoHorizontalOverflow(page);
        await assertMinTouchHeight(page.getByTestId("sync-repositories-button"));
      });

      test(`Breach Attempts renders without horizontal overflow and meets touch targets at ${bp.name}`, async ({
        page,
      }) => {
        await page.goto("/dashboard/findings");
        await page.waitForLoadState("domcontentloaded");

        await assertNoHorizontalOverflow(page);
        await assertMinTouchHeight(page.getByTestId("tab-all-findings"));
        await assertMinTouchHeight(page.getByTestId("findings-columns-menu-trigger"));

        const findingsTable = page.getByTestId("findings-table");
        const emptyState = page.getByText(/No Security Findings|No findings match/i);
        const hasTable = await findingsTable.isVisible().catch(() => false);

        if (hasTable) {
          const rows = page.getByTestId("finding-row");
          if ((await rows.count()) > 0) {
            const firstRow = rows.first();
            await expect(firstRow).toBeVisible();
            await expect(firstRow.getByTestId("finding-severity").first()).toBeVisible();
            await expect(firstRow.getByTestId("finding-file").first()).toBeVisible();

            await firstRow.click();
            await assertMinTouchHeight(firstRow.getByTestId("triage-status-select"));
            await assertMinTouchHeight(firstRow.getByTestId("save-triage-button"));
          }
        } else {
          await expect(emptyState).toBeVisible();
        }
      });

      test(`Defense Strategy renders without horizontal overflow and meets touch targets at ${bp.name}`, async ({
        page,
      }) => {
        await page.goto("/dashboard/policies");
        await page.waitForLoadState("domcontentloaded");

        await expect(page.getByRole("heading", { name: "The Rules" })).toBeVisible({
          timeout: 15_000,
        });
        await assertNoHorizontalOverflow(page);

        await assertMinTouchHeight(page.getByTestId("export-policies-button"));
        await assertMinTouchHeight(page.getByTestId("import-policies-button"));
        await assertMinTouchHeight(page.locator("button[data-testid^='edit-policy-']"));
        await assertMinTouchHeight(page.locator("button[data-testid^='history-policy-']"));

        const effectivenessTable = page.getByTestId("policy-effectiveness-table");
        if (await effectivenessTable.isVisible().catch(() => false)) {
          await assertNoHorizontalOverflow(page);
        }
      });

      test(`Vault Logs renders without horizontal overflow and meets touch targets at ${bp.name}`, async ({
        page,
      }) => {
        await page.goto("/dashboard/audit");
        await page.waitForLoadState("domcontentloaded");

        await assertNoHorizontalOverflow(page);

        if (bp.width < 768) {
          await expect(page.getByTestId("audit-log-cards")).toBeVisible();
        }
        await assertMinTouchHeight(page.getByRole("button", { name: /previous page/i }));
        await assertMinTouchHeight(page.getByRole("button", { name: /next page/i }));
      });
    });
  }

  test.describe("Public & Analytics Mobile Viewport Checks (360px)", () => {
    test.use({ viewport: { width: 360, height: 640 } });

    test("renders login page correctly on mobile viewports without horizontal overflow", async ({
      page,
    }) => {
      await page.goto("/login");
      await expect(page).toHaveTitle(/SecureFlow/i);
      await expect(page.locator("body")).toBeVisible();
      await assertNoHorizontalOverflow(page);
    });

    test("heist transmission view adapts to mobile screen bounds", async ({ page }) => {
      await page.goto("/share/heist");
      await expect(page.locator("main")).toBeVisible();
      await assertNoHorizontalOverflow(page);
    });

    test("Analytics page has no horizontal overflow at 360px and comparison table has scroll hint", async ({
      page,
    }) => {
      await page.goto("/dashboard/analytics");
      await page.waitForLoadState("domcontentloaded");

      await assertNoHorizontalOverflow(page);

      const tableContainer = page.getByTestId("analytics-table-container");
      const emptyState = page.getByText(/No Repositories/i);
      const hasTable = await tableContainer.isVisible().catch(() => false);

      if (hasTable) {
        await expect(page.getByTestId("analytics-table-scroll-hint")).toBeVisible();
      } else {
        await expect(emptyState).toBeVisible();
      }
    });
  });
});
