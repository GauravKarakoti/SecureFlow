import { describe, expect, it } from "vitest";
import {
  chunkCheckRunAnnotations,
  clampAnnotationLineRange,
  type CheckRunAnnotationItem,
} from "./check-run-batcher";
import { buildScanCheckRunOutput } from "./check-run";

describe("check-run-batcher (#2783)", () => {
  it("clamps inverted or negative line ranges and aligns to diff hunk bounds", () => {
    const fixed = clampAnnotationLineRange(
      {
        path: "src\\auth\\login.ts",
        start_line: 100,
        end_line: 90,
        annotation_level: "failure",
        message: "SQLi",
      },
      [{ start: 10, end: 25 }],
    );

    expect(fixed).not.toBeNull();
    expect(fixed?.path).toBe("src/auth/login.ts");
    expect(fixed?.start_line).toBe(25);
    expect(fixed?.end_line).toBe(25);

    expect(
      clampAnnotationLineRange({
        path: "   ",
        start_line: 1,
        end_line: 1,
        annotation_level: "notice",
        message: "bad",
      }),
    ).toBeNull();
  });

  it("batches >50 annotations sorted by severity and formats overflow summary", () => {
    const items: CheckRunAnnotationItem[] = Array.from({ length: 120 }, (_, i) => ({
      path: `src/file-${String(i).padStart(3, "0")}.ts`,
      start_line: i + 1,
      end_line: i + 1,
      annotation_level: i % 3 === 0 ? "failure" : i % 3 === 1 ? "warning" : "notice",
      message: `Issue ${i}`,
    }));

    const result = chunkCheckRunAnnotations(items, {
      batchSize: 50,
      maxTotalAnnotations: 100,
    });

    expect(result.batches).toHaveLength(2);
    expect(result.batches[0]).toHaveLength(50);
    expect(result.batches[1]).toHaveLength(50);
    expect(result.batches[0][0].annotation_level).toBe("failure");
    expect(result.overflowCount).toBe(20);
    expect(result.overflowSummary).toContain("20 additional annotation(s) omitted");
  });

  it("wires into buildScanCheckRunOutput for 60+ findings", () => {
    const findings = Array.from({ length: 65 }, (_, i) => ({
      type: "Vulnerability",
      severity: i < 10 ? "CRITICAL" : "MEDIUM",
      description: `Finding ${i}`,
      fileLocation: `src/mod-${i}.ts`,
      lineStart: 5,
      lineEnd: 5,
    }));

    const payload = buildScanCheckRunOutput({
      decision: "BLOCK",
      findingsCount: findings.length,
      fileCount: 65,
      findings,
    });

    expect(payload.annotationBatches).toHaveLength(2);
    expect(payload.annotationBatches[0]).toHaveLength(50);
    expect(payload.annotationBatches[1]).toHaveLength(15);
    expect(payload.annotationBatches[0][0].annotation_level).toBe("failure");
  });
});
