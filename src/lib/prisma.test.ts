import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import fs from "node:fs";
import path from "node:path";

vi.unmock("./prisma");
vi.unmock("@/lib/prisma");

import { getDatabaseConnectionString, getPgPoolConfig } from "./prisma";

function collectCodeFiles(dir: string): string[] {
  const results: string[] = [];
  if (!fs.existsSync(dir)) return results;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.name === "node_modules" || entry.name === ".next") continue;
    const fullPath = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      results.push(...collectCodeFiles(fullPath));
    } else if (/\.(ts|tsx|js|jsx|mjs|cjs)$/.test(entry.name)) {
      results.push(fullPath);
    }
  }
  return results;
}

describe("Prisma Connection Pooling Configuration", () => {
  beforeEach(() => {
    vi.unstubAllEnvs();
  });

  afterEach(() => {
    vi.unstubAllEnvs();
  });

  describe("getDatabaseConnectionString", () => {
    it("returns DATABASE_POOL_URL in production environment if set", () => {
      vi.stubEnv("NODE_ENV", "production");
      vi.stubEnv("DATABASE_POOL_URL", "postgresql://user:pass@pooler.neon.tech/db");
      vi.stubEnv("DATABASE_URL", "postgresql://user:pass@direct.neon.tech/db");

      expect(getDatabaseConnectionString()).toBe("postgresql://user:pass@pooler.neon.tech/db");
    });

    it("falls back to DATABASE_URL in production if DATABASE_POOL_URL is not set", () => {
      vi.stubEnv("NODE_ENV", "production");
      delete process.env.DATABASE_POOL_URL;
      vi.stubEnv("DATABASE_URL", "postgresql://user:pass@direct.neon.tech/db");

      expect(getDatabaseConnectionString()).toBe("postgresql://user:pass@direct.neon.tech/db");
    });

    it("returns DATABASE_POOL_URL in non-production if set", () => {
      vi.stubEnv("NODE_ENV", "development");
      vi.stubEnv("DATABASE_POOL_URL", "postgresql://user:pass@pooler.neon.tech/db");

      expect(getDatabaseConnectionString()).toBe("postgresql://user:pass@pooler.neon.tech/db");
    });

    it("returns DATABASE_URL in development when DATABASE_POOL_URL is unset", () => {
      vi.stubEnv("NODE_ENV", "development");
      delete process.env.DATABASE_POOL_URL;
      vi.stubEnv("DATABASE_URL", "postgresql://user:pass@localhost:5432/secureflow");

      expect(getDatabaseConnectionString()).toBe(
        "postgresql://user:pass@localhost:5432/secureflow",
      );
    });
  });

  describe("getPgPoolConfig", () => {
    it("uses default serverless pool max of 10 and timeout options", () => {
      vi.stubEnv("DATABASE_URL", "postgresql://user:pass@localhost:5432/secureflow");
      delete process.env.DB_POOL_MAX;

      const config = getPgPoolConfig();
      expect(config.connectionString).toBe("postgresql://user:pass@localhost:5432/secureflow");
      expect(config.max).toBe(10);
      expect(config.idleTimeoutMillis).toBe(30000);
      expect(config.connectionTimeoutMillis).toBe(10000);
    });

    it("respects DB_POOL_MAX override from environment", () => {
      vi.stubEnv("DB_POOL_MAX", "5");
      vi.stubEnv("DATABASE_URL", "postgresql://user:pass@localhost:5432/secureflow");

      const config = getPgPoolConfig();
      expect(config.max).toBe(5);
    });

    it("allows overriding connection string directly", () => {
      const customString = "postgresql://custom:secret@customhost:5432/customdb";
      const config = getPgPoolConfig(customString);

      expect(config.connectionString).toBe(customString);
    });
  });

  describe("Global PrismaClient singleton & single-instantiation guard (#2914)", () => {
    it("reuses a single globalThis.prismaGlobal instance in both development and production", async () => {
      for (const nodeEnv of ["development", "production"] as const) {
        vi.resetModules();
        delete (globalThis as Record<string, unknown>).prismaGlobal;
        vi.stubEnv("NODE_ENV", nodeEnv);
        vi.stubEnv("NEXT_PUBLIC_MOCK_DB", "true");
        if (nodeEnv === "production") {
          vi.stubEnv("CI", "true");
        }

        const firstMod = await import("./prisma");
        const firstInstance = firstMod.default;
        expect((globalThis as Record<string, unknown>).prismaGlobal).toBe(firstInstance);

        vi.resetModules();
        const secondMod = await import("./prisma");
        expect(secondMod.default).toBe(firstInstance);
      }

      delete (globalThis as Record<string, unknown>).prismaGlobal;
      vi.resetModules();
    });

    it("forbids creating extra PrismaClient instances outside src/lib/prisma.ts", () => {
      const rootDir = process.cwd();
      const files = [
        ...collectCodeFiles(path.join(rootDir, "src")),
        ...collectCodeFiles(path.join(rootDir, "scripts")),
      ];

      const instantiations: Array<{ file: string; count: number }> = [];
      for (const file of files) {
        if (file.endsWith(".test.ts") || file.endsWith(".test.tsx")) continue;
        const content = fs.readFileSync(file, "utf8");
        const matches = content.match(/\bnew\s+PrismaClient\b/g);
        if (matches && matches.length > 0) {
          instantiations.push({
            file: path.relative(rootDir, file),
            count: matches.length,
          });
        }
      }

      expect(instantiations).toEqual([{ file: "src/lib/prisma.ts", count: 1 }]);
    });
  });
});
