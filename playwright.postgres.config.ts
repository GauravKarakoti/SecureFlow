import { generateKeyPairSync } from "node:crypto";
import { defineConfig, devices } from "@playwright/test";

const MOCK_UPSTREAM_PORT = Number(process.env.MOCK_UPSTREAM_PORT || 4199);
const MOCK_UPSTREAM_URL = `http://127.0.0.1:${MOCK_UPSTREAM_PORT}`;
const APP_PORT = Number(process.env.PLAYWRIGHT_POSTGRES_PORT || 9002);
const APP_URL = process.env.AUTH_URL || `http://localhost:${APP_PORT}`;
const TEST_DATABASE_URL =
  process.env.DATABASE_URL || "postgresql://ci:ci@localhost:5432/secureflow_e2e";

// Generate an ephemeral RSA signing key so Octokit App JWT signing runs cleanly
// without storing static key material in the repository.
const { privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
const EPHEMERAL_GITHUB_PRIVATE_KEY =
  process.env.GITHUB_PRIVATE_KEY || privateKey.export({ type: "pkcs8", format: "pem" }).toString();

export default defineConfig({
  testDir: "./e2e",
  testMatch: ["webhook-pr-pipeline.spec.ts", "policies-postgres.spec.ts"],
  timeout: 90_000,
  expect: {
    timeout: 15_000,
  },
  fullyParallel: false,
  workers: 1,
  retries: process.env.CI ? 1 : 0,
  reporter: [["list"], ["html", { open: "never", outputFolder: "playwright-report-postgres" }]],

  use: {
    baseURL: APP_URL,
    trace: "on-first-retry",
    screenshot: "only-on-failure",
  },

  webServer: {
    command: process.env.CI ? `npm run start -- -p ${APP_PORT}` : `npx next dev -p ${APP_PORT}`,
    url: APP_URL,
    reuseExistingServer: !process.env.CI,
    timeout: 180_000,
    stdout: "pipe",
    stderr: "pipe",
    env: {
      DATABASE_URL: TEST_DATABASE_URL,
      DATABASE_POOL_URL: process.env.DATABASE_POOL_URL || TEST_DATABASE_URL,
      NEXT_PUBLIC_MOCK_DB: "false",
      E2E_INLINE_WEBHOOK_WORKER: "true",
      ALLOW_INLINE_WEBHOOK_WORKER: "true",
      ALLOW_INSECURE_LOCAL_GITHUB_API: "true",
      GITHUB_API_URL: MOCK_UPSTREAM_URL,
      GROQ_BASE_URL: MOCK_UPSTREAM_URL,
      GROQ_API_KEY: process.env.GROQ_API_KEY || "e2e-mock-groq-key",
      LOCAL_AI_URL: `${MOCK_UPSTREAM_URL}/openai/v1`,
      LOCAL_AI_MODEL: "e2e-mock-model",
      GITHUB_APP_ID: process.env.GITHUB_APP_ID || "1",
      GITHUB_WEBHOOK_SECRET: process.env.GITHUB_WEBHOOK_SECRET || "e2e-webhook-secret",
      GITHUB_PRIVATE_KEY: EPHEMERAL_GITHUB_PRIVATE_KEY,
      GITHUB_CLIENT_ID: process.env.GITHUB_CLIENT_ID || "e2e-client-id",
      GITHUB_CLIENT_SECRET: process.env.GITHUB_CLIENT_SECRET || "e2e-client-secret",
      NEXT_PUBLIC_APP_URL: APP_URL,
      AUTH_TRUST_HOST: "true",
      NEXTAUTH_TRUST_HOST: "true",
      AUTH_URL: APP_URL,
      NEXTAUTH_URL: APP_URL,
      AUTH_SECRET: process.env.AUTH_SECRET || "e2e-test-secret-key",
      NEXTAUTH_SECRET: process.env.NEXTAUTH_SECRET || "e2e-test-secret-key",
      NEXT_PUBLIC_MOCK_AUTH: "true",
      ALLOW_MOCK_AUTH: "true",
    },
  },

  projects: [
    {
      name: "chromium",
      use: { ...devices["Desktop Chrome"] },
    },
  ],
});
