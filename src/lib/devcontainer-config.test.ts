import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { validateEnv } from "./env";

const ROOT = process.cwd();

function parseEnvText(raw: string): Record<string, string> {
  const result: Record<string, string> = {};
  for (const line of raw.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;
    const eqIndex = trimmed.indexOf("=");
    if (eqIndex <= 0) continue;
    const key = trimmed.slice(0, eqIndex).trim();
    let val = trimmed.slice(eqIndex + 1).trim();
    if ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) {
      val = val.slice(1, -1);
    }
    result[key] = val;
  }
  return result;
}

describe("Dev Container configuration (#2593)", () => {
  it("forwards dashboard port 9002 and configures create + start automation", () => {
    const config = JSON.parse(
      fs.readFileSync(path.join(ROOT, ".devcontainer/devcontainer.json"), "utf8"),
    );

    expect(config.dockerComposeFile).toBe("docker-compose.yml");
    expect(config.service).toBe("app");
    expect(config.forwardPorts).toEqual(expect.arrayContaining([9002, 5432, 6379]));
    expect(config.postCreateCommand).toContain("post-create.sh");
    expect(config.postStartCommand).toContain("start-dev.sh");
  });

  it("defines app, postgres db, and redis services with safe defaults in docker-compose.yml", () => {
    const compose = fs.readFileSync(path.join(ROOT, ".devcontainer/docker-compose.yml"), "utf8");

    expect(compose).toContain("postgres:16-alpine");
    expect(compose).toContain("redis:7-alpine");
    expect(compose).toContain("pg_isready");
    expect(compose).toContain("redis-cli");
    expect(compose).toContain("NEXT_PUBLIC_MOCK_AUTH");
    expect(compose).toContain("MOCK_LLM");
  });

  it("installs CLI package dependencies, runs migrations, and generates a valid .env from .env.example", () => {
    const postCreate = fs.readFileSync(path.join(ROOT, ".devcontainer/post-create.sh"), "utf8");
    expect(postCreate).toContain("packages/cli");
    expect(postCreate).toContain("npm run cli:build");
    expect(postCreate).toContain("npx prisma generate");
    expect(postCreate).toContain("npx prisma migrate deploy");

    // Simulate post-create.sh transformations against .env.example
    const exampleLines = fs
      .readFileSync(path.join(ROOT, ".env.example"), "utf8")
      .split(/\r?\n/)
      .map((line) => {
        if (/^DATABASE_URL=/.test(line)) {
          return 'DATABASE_URL="postgresql://secureflow:secureflow@db:5432/secureflow?schema=public"';
        }
        if (/^DATABASE_POOL_URL=/.test(line)) {
          return 'DATABASE_POOL_URL="postgresql://secureflow:secureflow@db:5432/secureflow?schema=public"';
        }
        if (/^REDIS_URL=/.test(line)) {
          return 'REDIS_URL="redis://redis:6379"';
        }
        if (/^(UPSTASH_REDIS_REST_URL|GITHUB_API_URL|GITHUB_WEB_URL)=/.test(line)) {
          return `# ${line}`;
        }
        if (/^AUTH_SECRET=/.test(line)) {
          return 'AUTH_SECRET="devcontainer-insecure-auth-secret-for-local-dev-only-32bytes"';
        }
        if (/^AUTH_URL=/.test(line)) {
          return 'AUTH_URL="http://localhost:9002"';
        }
        if (/^NEXT_PUBLIC_APP_URL=/.test(line)) {
          return 'NEXT_PUBLIC_APP_URL="http://localhost:9002"';
        }
        if (/^GROQ_API_KEY=/.test(line)) {
          return 'GROQ_API_KEY="test-key"';
        }
        if (/^MOCK_LLM=/.test(line)) {
          return 'MOCK_LLM="true"';
        }
        if (/^NEXT_PUBLIC_MOCK_AUTH=/.test(line)) {
          return 'NEXT_PUBLIC_MOCK_AUTH="true"';
        }
        if (/^ALLOW_MOCK_AUTH=/.test(line)) {
          return 'ALLOW_MOCK_AUTH="true"';
        }
        return line;
      })
      .join("\n");

    const parsedEnv = parseEnvText(exampleLines);
    const validated = validateEnv(parsedEnv);
    expect(validated.DATABASE_URL).toContain("@db:5432/secureflow");
    expect(validated.REDIS_URL).toBe("redis://redis:6379");
    expect(validated.AUTH_URL).toBe("http://localhost:9002");
  });

  it("documents devcontainer usage, port 9002, no-secret defaults, and CLI setup in README.md", () => {
    const readme = fs.readFileSync(path.join(ROOT, "README.md"), "utf8");

    expect(readme).toContain("Dev Container");
    expect(readme).toContain("Codespaces");
    expect(readme).toContain(".env.example");
    expect(readme).toContain("packages/cli");
    expect(readme).toContain("9002");
  });
});
