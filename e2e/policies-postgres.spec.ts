import { PrismaPg } from "@prisma/adapter-pg";
import { PrismaClient } from "@prisma/client";
import { Pool } from "pg";
import { BUILT_IN_POLICIES } from "../src/lib/policies/built-in";
import { toStoredSeverity } from "../src/lib/severity";
import { expect, setMockSession, test } from "./fixtures";

const TEST_USER_ID = "mock-admin-id";
const TEST_USER_EMAIL = "admin@secureflow.test";
const TEST_DATABASE_URL =
  process.env.DATABASE_URL || "postgresql://ci:ci@localhost:5432/secureflow_e2e";

const SEEDED_TEMPLATE_NAME = "Enforce Parameterized Queries";

test.describe
  .serial("Defense Strategy (/dashboard/policies) E2E with Seeded PostgreSQL (#2506)", () => {
  let pool: Pool;
  let prisma: PrismaClient;
  const createdPolicyNames: string[] = [];

  test.beforeAll(async () => {
    pool = new Pool({ connectionString: TEST_DATABASE_URL });
    const adapter = new PrismaPg(pool);
    prisma = new PrismaClient({ adapter });

    // Ensure the mock-admin user exists for UserPolicyToggle / PolicyVersion / AuditLog FKs
    await prisma.user.upsert({
      where: { id: TEST_USER_ID },
      update: { name: "Mock Admin", email: TEST_USER_EMAIL },
      create: {
        id: TEST_USER_ID,
        name: "Mock Admin",
        email: TEST_USER_EMAIL,
      },
    });

    // Ensure built-in templates are seeded (idempotent alongside CI `prisma db seed`)
    await prisma.policyTemplate.createMany({
      skipDuplicates: true,
      data: BUILT_IN_POLICIES.map((p) => ({
        name: p.name,
        description: p.description,
        severity: toStoredSeverity(p.severity),
        action: p.action,
        isDefault: p.isDefault,
        rules: p.rules,
        helpUrl: p.helpUrl,
        guidance: p.guidance,
      })),
    });

    // Clear any leftover toggles from prior aborted runs for this test user
    await prisma.userPolicyToggle.deleteMany({
      where: { userId: TEST_USER_ID },
    });
  });

  test.afterEach(async () => {
    if (createdPolicyNames.length > 0) {
      await prisma.policyTemplate.deleteMany({
        where: { name: { in: createdPolicyNames } },
      });
      await prisma.auditLog.deleteMany({
        where: {
          userId: TEST_USER_ID,
          resource: { in: createdPolicyNames.map((n) => `policy:${n}`) },
        },
      });
      createdPolicyNames.length = 0;
    }

    await prisma.userPolicyToggle.deleteMany({
      where: { userId: TEST_USER_ID },
    });
  });

  test.afterAll(async () => {
    await prisma.auditLog
      .deleteMany({
        where: { userId: TEST_USER_ID, resource: `policy:${SEEDED_TEMPLATE_NAME}` },
      })
      .catch(() => {});
    await prisma?.$disconnect().catch(() => {});
    await pool?.end().catch(() => {});
  });

  test("navigates to Defense Strategy and toggles a seeded policy template persistently", async ({
    page,
    baseURL,
  }) => {
    await setMockSession(page, "admin", baseURL);
    await page.goto("/dashboard");

    const defenseLink = page.getByRole("link", { name: /Defense Strategy/i }).first();
    await expect(defenseLink).toBeVisible();
    await defenseLink.click();

    await expect(page).toHaveURL(/\/dashboard\/policies/);
    await expect(page.getByRole("heading", { name: "The Rules" })).toBeVisible();
    await expect(page.getByText("Programmatic Rule Set")).toBeVisible();

    const toggleSwitch = page.getByRole("switch", {
      name: new RegExp(`^(Enable|Disable) rule: ${SEEDED_TEMPLATE_NAME}$`, "i"),
    });
    await expect(toggleSwitch).toBeVisible();

    const initialChecked = await toggleSwitch.getAttribute("aria-checked");
    const nextChecked = initialChecked === "true" ? "false" : "true";

    await toggleSwitch.click();
    await expect(toggleSwitch).toHaveAttribute("aria-checked", nextChecked);

    // Verify persistence across full page reload from PostgreSQL
    await page.reload();
    const reloadedSwitch = page.getByRole("switch", {
      name: new RegExp(`^(Enable|Disable) rule: ${SEEDED_TEMPLATE_NAME}$`, "i"),
    });
    await expect(reloadedSwitch).toHaveAttribute("aria-checked", nextChecked);

    // Restore original toggle state
    await reloadedSwitch.click();
    await expect(reloadedSwitch).toHaveAttribute("aria-checked", initialChecked ?? "true");
  });

  test("validates required fields, https help URL, and duplicate names when creating a policy", async ({
    page,
    baseURL,
  }) => {
    await setMockSession(page, "admin", baseURL);
    await page.goto("/dashboard/policies");

    const createButton = page.getByTestId("create-policy-button");
    await expect(createButton).toBeVisible();
    await createButton.click();

    const dialog = page.getByTestId("create-policy-dialog");
    await expect(dialog).toBeVisible();

    // 1. Empty policy name
    await page.getByTestId("submit-create-policy").click();
    await expect(page.getByTestId("create-policy-error")).toContainText(
      "Policy name cannot be empty",
    );

    // 2. Empty description
    await page.getByTestId("create-policy-name").fill(`E2E Validation Policy ${Date.now()}`);
    await page.getByTestId("submit-create-policy").click();
    await expect(page.getByTestId("create-policy-error")).toContainText(
      "Policy description cannot be empty",
    );

    // 3. Invalid non-HTTPS help URL
    await page.getByTestId("create-policy-description").fill("Validation check description.");
    await page.getByTestId("create-policy-help-url").fill("http://insecure.example.com/docs");
    await page.getByTestId("submit-create-policy").click();
    await expect(page.getByTestId("create-policy-error")).toContainText(
      "Policy helpUrl must use https:// protocol",
    );

    // 4. Duplicate seeded policy name rejected by server action
    await page.getByTestId("create-policy-help-url").fill("");
    await page.getByTestId("create-policy-name").fill(SEEDED_TEMPLATE_NAME);
    await page.getByTestId("submit-create-policy").click();
    await expect(page.getByTestId("create-policy-error")).toContainText("already exists");
    await expect(dialog).toBeVisible();
  });

  test("creates a custom policy, persists it in PostgreSQL, and deletes it cleanly", async ({
    page,
    baseURL,
  }) => {
    const customName = `E2E Custom Guardrail ${Date.now()}-${Math.random().toString(36).slice(2, 7)}`;
    createdPolicyNames.push(customName);

    await setMockSession(page, "admin", baseURL);
    await page.goto("/dashboard/policies");

    // Built-in seeded template cannot be deleted
    await expect(page.getByRole("button", { name: `Delete ${SEEDED_TEMPLATE_NAME}` })).toHaveCount(
      0,
    );

    // Open Create Custom Policy modal
    await page.getByTestId("create-policy-button").click();
    const dialog = page.getByTestId("create-policy-dialog");
    await expect(dialog).toBeVisible();

    await page.getByTestId("create-policy-name").fill(customName);
    await page
      .getByTestId("create-policy-description")
      .fill("Blocks insecure dynamic code execution in E2E verification.");
    await page.getByTestId("create-policy-severity").selectOption("CRITICAL");
    await page.getByTestId("create-policy-action").selectOption("BLOCK");
    await page.getByTestId("create-policy-rules").fill("code/eval/*\ncode/new-function");
    await page.getByTestId("create-policy-help-url").fill("https://secureflow.example.com/eval");

    await page.getByTestId("submit-create-policy").click();
    await expect(dialog).toBeHidden();

    // New custom policy renders in the UI and persists across reload
    await expect(page.getByText(customName)).toBeVisible();
    await expect(page.locator("pre")).toContainText(customName);

    await page.reload();
    await expect(page.getByText(customName)).toBeVisible();

    // Confirm row exists in PostgreSQL
    const dbRow = await prisma.policyTemplate.findFirst({ where: { name: customName } });
    expect(dbRow).not.toBeNull();

    // Delete the custom policy via the card Delete button + confirmation dialog
    const deleteBtn = page.getByRole("button", { name: `Delete ${customName}` });
    await expect(deleteBtn).toBeVisible();
    await deleteBtn.click();

    const confirmBtn = page.getByRole("button", { name: "Confirm Delete" });
    await expect(confirmBtn).toBeVisible();
    await confirmBtn.click();

    await expect(page.getByText(customName)).toHaveCount(0);

    await page.reload();
    await expect(page.getByText(customName)).toHaveCount(0);

    const deletedRow = await prisma.policyTemplate.findFirst({ where: { name: customName } });
    expect(deletedRow).toBeNull();
  });
});
