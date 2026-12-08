import { defineConfig, devices } from "@playwright/test";

export default defineConfig({
  testDir: process.env.PLAYWRIGHT_TEST_DIR || ".",
  testMatch: ["e2e/**/*.spec.ts", "tests/e2e/**/*.spec.ts"],
  timeout: 60_000,
  expect: {
    timeout: 15_000,
    toHaveScreenshot: {
      maxDiffPixelRatio: 0.02,
      animations: "disabled",
    },
  },
  snapshotPathTemplate: "{testDir}/e2e/__screenshots__/{arg}{ext}",
  fullyParallel: true,
  retries: process.env.CI ? 2 : 0,
  workers: process.env.CI ? 2 : undefined,
  reporter: [["list"], ["html", { open: "never" }]],

  use: {
    baseURL: process.env.AUTH_URL || "http://localhost:9002",
    trace: "on-first-retry",
    screenshot: "only-on-failure",
    video: "retain-on-failure",
  },

  webServer: {
    command: process.env.CI ? "npm run build && npm run start -- -p 9002" : "npm run dev",
    url: process.env.AUTH_URL || "http://localhost:9002",
    reuseExistingServer: !process.env.CI,
    timeout: 180_000,
    stdout: "pipe",
    stderr: "pipe",
    env: {
      DATABASE_URL: process.env.DATABASE_URL || "postgresql://ci:ci@localhost:5432/secureflow",
      DATABASE_POOL_URL:
        process.env.DATABASE_POOL_URL ||
        process.env.DATABASE_URL ||
        "postgresql://ci:ci@localhost:5432/secureflow",
      GROQ_API_KEY: process.env.GROQ_API_KEY || "ci-build-placeholder",
      GITHUB_APP_ID: process.env.GITHUB_APP_ID || "1",
      GITHUB_WEBHOOK_SECRET: process.env.GITHUB_WEBHOOK_SECRET || "e2e-webhook-secret",
      GITLAB_WEBHOOK_TOKEN: process.env.GITLAB_WEBHOOK_TOKEN || "e2e-gitlab-token",
      BITBUCKET_WEBHOOK_SECRET: process.env.BITBUCKET_WEBHOOK_SECRET || "e2e-bitbucket-secret",
      GITHUB_PRIVATE_KEY:
        process.env.GITHUB_PRIVATE_KEY ||
        "-----BEGIN PRIVATE KEY-----\nMIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQC3\n-----END PRIVATE KEY-----",
      GITHUB_CLIENT_ID: process.env.GITHUB_CLIENT_ID || "ci-build-placeholder",
      GITHUB_CLIENT_SECRET: process.env.GITHUB_CLIENT_SECRET || "ci-build-placeholder",
      NEXT_PUBLIC_APP_URL: process.env.NEXT_PUBLIC_APP_URL || "http://localhost:9002",
      // ⭐ Auth.js configuration for E2E test server
      AUTH_TRUST_HOST: "true",
      NEXTAUTH_TRUST_HOST: "true",
      AUTH_URL: process.env.AUTH_URL || "http://localhost:9002",
      NEXTAUTH_URL: process.env.AUTH_URL || "http://localhost:9002",
      AUTH_SECRET: process.env.AUTH_SECRET || "e2e-test-secret-key",
      NEXTAUTH_SECRET: process.env.NEXTAUTH_SECRET || "e2e-test-secret-key",
      NEXT_PUBLIC_MOCK_DB: "true",
      E2E_MOCK_QUEUE_JOB: "true",
      NEXT_PUBLIC_MOCK_AUTH: "true",
      // Server-only opt-in required alongside NEXT_PUBLIC_MOCK_AUTH so the mock
      ALLOW_MOCK_AUTH: "true",
      ...(process.env.SECUREFLOW_FIXED_CLOCK_ISO
        ? { SECUREFLOW_FIXED_CLOCK_ISO: process.env.SECUREFLOW_FIXED_CLOCK_ISO }
        : {}),
    },
  },

  projects: [
    {
      name: "chromium",
      use: { ...devices["Desktop Chrome"] },
      testIgnore: [
        "**/visual-regression.spec.ts",
        "**/webhook-pr-pipeline.spec.ts",
        "**/policies-postgres.spec.ts",
      ],
    },
    {
      name: "Mobile Safari",
      use: { ...devices["Mobile Safari"] },
      testIgnore: [
        "**/visual-regression.spec.ts",
        "**/webhook-pr-pipeline.spec.ts",
        "**/policies-postgres.spec.ts",
      ],
    },
    {
      name: "Pixel 5",
      use: { ...devices["Pixel 5"] },
      testIgnore: [
        "**/visual-regression.spec.ts",
        "**/webhook-pr-pipeline.spec.ts",
        "**/policies-postgres.spec.ts",
      ],
    },
    {
      name: "visual",
      testMatch: /visual-regression\.spec\.ts/,
      use: {
        ...devices["Desktop Chrome"],
        viewport: { width: 1280, height: 900 },
      },
    },
  ],
});
