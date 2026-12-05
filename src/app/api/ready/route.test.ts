import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const mockAuth = vi.hoisted(() => vi.fn());
const mockQueryRaw = vi.hoisted(() => vi.fn());

vi.mock("@/auth", () => ({ auth: mockAuth }));
vi.mock("@/lib/prisma", () => ({
  default: { $queryRaw: mockQueryRaw },
}));

import { GET } from "./route";

describe("GET /api/ready (readiness)", () => {
  const savedDatabaseUrl = process.env.DATABASE_URL;
  const savedDatabaseUrlFile = process.env.DATABASE_URL_FILE;
  const savedAuthSecret = process.env.AUTH_SECRET;
  const savedAuthSecretFile = process.env.AUTH_SECRET_FILE;

  beforeEach(() => {
    vi.clearAllMocks();
    process.env.DATABASE_URL = "postgresql://user:supersecret@db.internal:5432/secureflow";
    delete process.env.DATABASE_URL_FILE;
    process.env.AUTH_SECRET = "test-ready-auth-secret";
    delete process.env.AUTH_SECRET_FILE;
    mockQueryRaw.mockResolvedValue([{ "?column?": 1 }]);
  });

  afterEach(() => {
    if (savedDatabaseUrl === undefined) delete process.env.DATABASE_URL;
    else process.env.DATABASE_URL = savedDatabaseUrl;
    if (savedDatabaseUrlFile === undefined) delete process.env.DATABASE_URL_FILE;
    else process.env.DATABASE_URL_FILE = savedDatabaseUrlFile;
    if (savedAuthSecret === undefined) delete process.env.AUTH_SECRET;
    else process.env.AUTH_SECRET = savedAuthSecret;
    if (savedAuthSecretFile === undefined) delete process.env.AUTH_SECRET_FILE;
    else process.env.AUTH_SECRET_FILE = savedAuthSecretFile;
  });

  it("returns 200 when required env vars are present and Prisma SELECT 1 succeeds", async () => {
    const res = await GET();
    expect(res.status).toBe(200);
    expect(res.headers.get("cache-control")).toBe("no-store, no-cache, must-revalidate");
    expect(mockAuth).not.toHaveBeenCalled();
    expect(mockQueryRaw).toHaveBeenCalledTimes(1);

    const body = await res.json();
    expect(body).toEqual({
      status: "ready",
      checks: { env: "ok", database: "ok" },
    });
  });

  it("accepts *_FILE companion secrets when direct env vars are unset", async () => {
    delete process.env.DATABASE_URL;
    delete process.env.AUTH_SECRET;

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "secureflow-ready-"));
    try {
      const dbFile = path.join(tmpDir, "db_url");
      const authFile = path.join(tmpDir, "auth_secret");
      fs.writeFileSync(dbFile, "postgresql://user:pass@localhost:5432/secureflow\n");
      fs.writeFileSync(authFile, "file-auth-secret\n");
      process.env.DATABASE_URL_FILE = dbFile;
      process.env.AUTH_SECRET_FILE = authFile;

      const res = await GET();
      expect(res.status).toBe(200);
      expect(await res.json()).toEqual({
        status: "ready",
        checks: { env: "ok", database: "ok" },
      });
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("returns 503 when the database is unreachable without leaking connection strings or errors", async () => {
    mockQueryRaw.mockRejectedValueOnce(
      new Error(
        "Can't reach database server at `postgresql://user:supersecret@db.internal:5432/secureflow`",
      ),
    );

    const res = await GET();
    expect(res.status).toBe(503);
    expect(res.headers.get("cache-control")).toBe("no-store, no-cache, must-revalidate");

    const body = await res.json();
    expect(body).toEqual({
      status: "not_ready",
      checks: { env: "ok", database: "error" },
    });

    const serialized = JSON.stringify(body);
    expect(serialized).not.toContain("supersecret");
    expect(serialized).not.toContain("db.internal");
    expect(serialized).not.toContain("postgresql://");
  });

  it("returns 503 when required env vars are missing without exposing var values", async () => {
    delete process.env.DATABASE_URL;

    const res = await GET();
    expect(res.status).toBe(503);
    expect(mockQueryRaw).not.toHaveBeenCalled();

    const body = await res.json();
    expect(body).toEqual({
      status: "not_ready",
      checks: { env: "error", database: "error" },
    });

    const serialized = JSON.stringify(body);
    expect(serialized).not.toContain("test-ready-auth-secret");
    expect(serialized).not.toContain("DATABASE_URL");
    expect(serialized).not.toContain("AUTH_SECRET");
  });

  it("returns 503 when AUTH_SECRET is missing even if database answers", async () => {
    delete process.env.AUTH_SECRET;

    const res = await GET();
    expect(res.status).toBe(503);
    expect(mockQueryRaw).toHaveBeenCalledTimes(1);
    expect(await res.json()).toEqual({
      status: "not_ready",
      checks: { env: "error", database: "ok" },
    });
  });
});
