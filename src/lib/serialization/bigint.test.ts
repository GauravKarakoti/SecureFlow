import { describe, expect, it, vi } from "vitest";
import fs from "node:fs";
import path from "node:path";
import { NextResponse } from "next/server";

vi.unmock("@/lib/prisma");

import "@/lib/prisma";
import {
  assertNoRawBigInt,
  containsRawBigInt,
  findRawBigIntPath,
  jsonWithBigInt,
  serializeBigIntId,
  serializeBigInts,
  serializePullRequestDto,
  serializeRepositoryDto,
} from "./bigint";

function collectSourceFiles(dir: string): string[] {
  const results: string[] = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.name === "node_modules" || entry.name === ".next") continue;
    const fullPath = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      results.push(...collectSourceFiles(fullPath));
    } else if (/\.(ts|tsx|js|jsx|mjs|cjs)$/.test(entry.name)) {
      results.push(fullPath);
    }
  }
  return results;
}

describe("BigInt explicit serialization helpers", () => {
  it("never defines BigInt.prototype.toJSON after importing prisma or codebase modules", () => {
    expect(Object.getOwnPropertyDescriptor(BigInt.prototype, "toJSON")).toBeUndefined();
    expect(() => JSON.stringify({ githubId: BigInt(9007199254740993) })).toThrow(TypeError);
  });

  it("has no BigInt.prototype assignment or declaration anywhere in src/", () => {
    const srcRoot = path.resolve(process.cwd(), "src");
    const files = collectSourceFiles(srcRoot);
    const offenders: string[] = [];

    for (const file of files) {
      if (file.endsWith("bigint.test.ts")) continue;
      const content = fs.readFileSync(file, "utf8");
      if (/BigInt\.prototype/.test(content)) {
        offenders.push(path.relative(srcRoot, file));
      }
    }

    expect(offenders).toEqual([]);
  });

  it("serializes scalar BigInt IDs while preserving null/undefined semantics", () => {
    expect(serializeBigIntId(BigInt("9007199254740993"))).toBe("9007199254740993");
    expect(serializeBigIntId(42)).toBe("42");
    expect(serializeBigIntId("123456")).toBe("123456");
    expect(serializeBigIntId(null)).toBeNull();
    expect(serializeBigIntId(undefined)).toBeNull();
  });

  it("maps Repository and PullRequest DTOs with string githubId while keeping the exact JSON shape", () => {
    const createdAt = new Date("2026-01-15T12:00:00.000Z");
    const repo = {
      id: "repo-1",
      githubId: BigInt("9007199254740993"),
      fullName: "acme/secureflow",
      owner: "acme",
      createdAt,
    };

    const repoDto = serializeRepositoryDto(repo);
    expect(repoDto).toEqual({
      id: "repo-1",
      githubId: "9007199254740993",
      fullName: "acme/secureflow",
      owner: "acme",
      createdAt,
    });
    expect(typeof repoDto.githubId).toBe("string");
    expect(containsRawBigInt(repoDto)).toBe(false);

    const pr = {
      id: "pr-1",
      githubId: BigInt("1099511627776"),
      number: 42,
      title: "Fix webhook auth",
      repository: repo,
      createdAt,
    };

    const prDto = serializePullRequestDto(pr);
    expect(prDto).toEqual({
      id: "pr-1",
      githubId: "1099511627776",
      number: 42,
      title: "Fix webhook auth",
      repository: {
        id: "repo-1",
        githubId: "9007199254740993",
        fullName: "acme/secureflow",
        owner: "acme",
        createdAt,
      },
      createdAt,
    });
    expect(containsRawBigInt(prDto)).toBe(false);
    expect(JSON.parse(JSON.stringify(prDto))).toMatchObject({
      githubId: "1099511627776",
      repository: { githubId: "9007199254740993" },
    });
  });

  it("recursively serializes nested BigInts while preserving Date instances and rejecting cycles", () => {
    const createdAt = new Date("2026-02-01T00:00:00.000Z");
    const payload = {
      meta: { ok: true },
      items: [
        { githubId: BigInt(1001), createdAt },
        { githubId: BigInt(-2002), nested: { altId: BigInt(99) } },
      ],
    };

    const serialized = serializeBigInts(payload);
    expect(serialized).toEqual({
      meta: { ok: true },
      items: [
        { githubId: "1001", createdAt },
        { githubId: "-2002", nested: { altId: "99" } },
      ],
    });
    expect(serialized.items[0].createdAt).toBe(createdAt);

    const cyclic: Record<string, unknown> = { id: BigInt(1) };
    cyclic.self = cyclic;
    expect(() => serializeBigInts(cyclic)).toThrow(/circular/i);
  });

  it("fails loudly when an unserialized route payload contains a raw BigInt", () => {
    const unserializedRoutePayload = {
      pullRequests: [
        {
          id: "pr-1",
          githubId: BigInt(555),
        },
      ],
    };

    expect(containsRawBigInt(unserializedRoutePayload)).toBe(true);
    expect(findRawBigIntPath(unserializedRoutePayload, "response")).toBe(
      "response.pullRequests[0].githubId",
    );
    expect(() => assertNoRawBigInt(unserializedRoutePayload, "response")).toThrow(
      /response\.pullRequests\[0\]\.githubId/,
    );
    expect(() => NextResponse.json(unserializedRoutePayload)).toThrow(TypeError);
  });

  it("produces a valid JSON NextResponse when using jsonWithBigInt", async () => {
    const res = jsonWithBigInt(
      {
        repository: {
          id: "repo-1",
          githubId: BigInt("9007199254740993"),
        },
      },
      { status: 200 },
    );

    expect(res.status).toBe(200);
    await expect(res.json()).resolves.toEqual({
      repository: {
        id: "repo-1",
        githubId: "9007199254740993",
      },
    });
  });
});
