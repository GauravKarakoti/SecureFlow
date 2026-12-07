import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import {
  aggregateScanTelemetry,
  computeScanDurationMs,
  formatScanDuration,
  formatTokenCount,
  normalizeTokenUsageFields,
} from "./telemetry";
import { scanResultCreateData } from "@/lib/scanner/scan-persistence";

describe("Scan duration & token telemetry helpers (#2544)", () => {
  it("computes duration in ms from start and end timestamps and returns null when missing", () => {
    const start = new Date("2026-12-07T10:00:00.000Z");
    const end = new Date("2026-12-07T10:00:02.450Z");

    expect(computeScanDurationMs(start, end)).toBe(2450);
    expect(computeScanDurationMs(null, end)).toBeNull();
    expect(computeScanDurationMs(start, null)).toBeNull();
    expect(computeScanDurationMs(end, start)).toBeNull();
  });

  it("distinguishes provider-reported token usage from missing usage and strips non-telemetry fields", () => {
    expect(normalizeTokenUsageFields(null)).toEqual({
      promptTokens: null,
      completionTokens: null,
      totalTokens: null,
    });

    expect(
      normalizeTokenUsageFields({
        promptTokens: 0,
        completionTokens: 0,
        totalTokens: 0,
        reported: false,
      }),
    ).toEqual({
      promptTokens: null,
      completionTokens: null,
      totalTokens: null,
    });

    // Never stores code content / prompt fields even if passed dynamically
    const dirtyInput = {
      promptTokens: 800,
      completionTokens: 200,
      reported: true,
      codeSnippet: "const secret = 'gsk_secret';",
      patch: "+console.log(process.env.SECRET);",
    } as any;

    const normalized = normalizeTokenUsageFields(dirtyInput);
    expect(normalized).toEqual({
      promptTokens: 800,
      completionTokens: 200,
      totalTokens: 1000,
    });
    expect(normalized).not.toHaveProperty("codeSnippet");
    expect(normalized).not.toHaveProperty("patch");
  });

  it("formats missing duration and tokens as Unknown rather than zero", () => {
    expect(formatScanDuration(null)).toBe("Unknown");
    expect(formatScanDuration(undefined)).toBe("Unknown");
    expect(formatScanDuration(450)).toBe("450ms");
    expect(formatScanDuration(1850)).toBe("1.85s");
    expect(formatScanDuration(90_000)).toBe("1.5m");

    expect(formatTokenCount(null)).toBe("Unknown");
    expect(formatTokenCount(undefined)).toBe("Unknown");
    expect(formatTokenCount(0)).toBe("0");
    expect(formatTokenCount(1450)).toBe("1,450");
  });

  it("aggregates scan duration and token totals while ignoring nulls without coercing them to zero", () => {
    const emptyAgg = aggregateScanTelemetry([
      { startedAt: null, completedAt: null, durationMs: null, promptTokens: null },
    ]);
    expect(emptyAgg.avgDurationMs).toBeNull();
    expect(emptyAgg.totalPromptTokens).toBeNull();
    expect(emptyAgg.totalCompletionTokens).toBeNull();
    expect(emptyAgg.totalTokens).toBeNull();

    const mixedAgg = aggregateScanTelemetry([
      {
        durationMs: 1200,
        promptTokens: 500,
        completionTokens: 100,
        totalTokens: 600,
      },
      {
        durationMs: null,
        promptTokens: null,
        completionTokens: null,
        totalTokens: null,
      },
      {
        startedAt: new Date("2026-12-07T10:00:00.000Z"),
        completedAt: new Date("2026-12-07T10:00:02.800Z"),
        promptTokens: 1000,
        completionTokens: 250,
        totalTokens: 1250,
      },
    ]);

    expect(mixedAgg.scansWithDuration).toBe(2);
    expect(mixedAgg.avgDurationMs).toBe(2000);
    expect(mixedAgg.scansWithTokenUsage).toBe(2);
    expect(mixedAgg.totalPromptTokens).toBe(1500);
    expect(mixedAgg.totalCompletionTokens).toBe(350);
    expect(mixedAgg.totalTokens).toBe(1850);
  });

  it("persists duration & token usage via scanResultCreateData with zero code content stored in usage fields", () => {
    const startedAt = new Date("2026-12-07T11:00:00.000Z");
    const completedAt = new Date("2026-12-07T11:00:03.200Z");

    const data = scanResultCreateData({
      pullRequestId: "pr-1",
      headSha: "abc1234",
      decision: "PASS",
      scoredFindings: [],
      findingsToPersist: [],
      startedAt,
      completedAt,
      tokenUsage: {
        promptTokens: 600,
        completionTokens: 150,
        totalTokens: 750,
        reported: true,
      },
    });

    expect(data.startedAt).toEqual(startedAt);
    expect(data.completedAt).toEqual(completedAt);
    expect(data.durationMs).toBe(3200);
    expect(data.promptTokens).toBe(600);
    expect(data.completionTokens).toBe(150);
    expect(data.totalTokens).toBe(750);

    const unknownData = scanResultCreateData({
      pullRequestId: "pr-1",
      decision: "PASS",
      scoredFindings: [],
      findingsToPersist: [],
      startedAt,
      completedAt,
      tokenUsage: null,
    });
    expect(unknownData.promptTokens).toBeNull();
    expect(unknownData.completionTokens).toBeNull();
    expect(unknownData.totalTokens).toBeNull();
  });

  it("defines ScanResult timing and token usage columns in schema.prisma and SQL migration", () => {
    const root = process.cwd();
    const schema = fs.readFileSync(path.join(root, "prisma/schema.prisma"), "utf8");
    const migration = fs.readFileSync(
      path.join(
        root,
        "prisma/migrations/20261207163000_scan_duration_and_token_usage/migration.sql",
      ),
      "utf8",
    );

    for (const col of [
      "startedAt",
      "completedAt",
      "durationMs",
      "promptTokens",
      "completionTokens",
      "totalTokens",
    ]) {
      expect(schema).toContain(col);
      expect(migration).toContain(`"${col}"`);
    }
  });
});
