import { describe, it, expect, vi } from "vitest";
import fs from "node:fs";
import path from "node:path";
import {
  DRIFT_ARGS,
  DRIFT_TIMEOUT_MS,
  describePrismaDiffResult,
  runPrismaDiff,
} from "./check-prisma-drift.mjs";

describe("Prisma Schema Drift Check (#2602)", () => {
  it("invokes prisma migrate diff comparing migrations against schema.prisma with --exit-code", () => {
    expect(DRIFT_ARGS).toEqual([
      "migrate",
      "diff",
      "--from-migrations",
      "prisma/migrations",
      "--to-schema",
      "prisma/schema.prisma",
      "--exit-code",
    ]);
  });

  it("reports success cleanly on exit code 0", () => {
    expect(describePrismaDiffResult({ status: 0 })).toEqual({
      exitCode: 0,
      message: "No schema drift detected.",
    });
  });

  it("returns exit code 2 with migration guidance when schema.prisma and migrations are out of sync", () => {
    const outcome = describePrismaDiffResult({ status: 2 });
    expect(outcome.exitCode).toBe(2);
    expect(outcome.message).toContain("Schema drift detected");
    expect(outcome.message).toContain("prisma migrate dev");
  });

  it("redacts PostgreSQL credentials from diagnostic error messages on exit code 1", () => {
    const outcome = describePrismaDiffResult({
      status: 1,
      stderr: "Connection failed: postgresql://ci:supersecret@localhost:5432/secureflow_shadow",
    });
    expect(outcome.exitCode).toBe(1);
    expect(outcome.message).toContain("postgresql://[redacted]@localhost:5432/secureflow_shadow");
    expect(outcome.message).not.toContain("supersecret");
  });

  it("returns exit code 124 on timeout", () => {
    const err = Object.assign(new Error("timed out"), { code: "ETIMEDOUT" });
    const outcome = describePrismaDiffResult({ status: null, error: err }, DRIFT_TIMEOUT_MS);
    expect(outcome.exitCode).toBe(124);
    expect(outcome.message).toContain("timed out after 60s");
  });

  it("passes resolved prisma binary and args to spawn", () => {
    const spawn = vi.fn<
      (
        cmd: string,
        args: string[],
        opts: { cwd: string; encoding: "utf8"; timeout: number; maxBuffer: number },
      ) => { status: number }
    >(() => ({ status: 0 }));
    const res = runPrismaDiff(DRIFT_ARGS, { timeoutMs: 12_345, spawn });

    expect(res).toEqual({ status: 0 });
    expect(spawn).toHaveBeenCalledTimes(1);
    const call = spawn.mock.calls[0];
    expect(call).toBeDefined();
    const [cmd, args, opts] = call!;
    expect(cmd).toBe(process.execPath);
    expect(args.slice(1)).toEqual(DRIFT_ARGS);
    expect(opts).toMatchObject({ timeout: 12_345, encoding: "utf8" });
  });

  it("keeps prisma.config.ts Neon-compatible without wiring shadowDatabaseUrl and configures CI drift checks", () => {
    const rootDir = path.resolve(__dirname, "..");
    const prismaConfig = fs.readFileSync(path.join(rootDir, "prisma.config.ts"), "utf8");
    expect(prismaConfig).toContain('process.env["DATABASE_POOL_URL"]');
    expect(prismaConfig).toContain('process.env["DATABASE_URL"]');
    expect(prismaConfig).not.toContain("shadowDatabaseUrl");
    expect(prismaConfig).not.toContain("SHADOW_DATABASE_URL");

    const ciYaml = fs.readFileSync(path.join(rootDir, ".github/workflows/ci.yml"), "utf8");
    const driftSection = ciYaml.slice(ciYaml.indexOf("prisma-drift-check:"));
    expect(driftSection).toContain("image: postgres:16");
    expect(driftSection).toContain("SHADOW_DATABASE_URL:");
    expect(driftSection).toContain("fetch-depth: 0");
    expect(driftSection).toContain("npm run db:check-drift");
    expect(driftSection).toContain("npm run db:check-migration-safety");
  });
});
