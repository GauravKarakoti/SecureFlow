import { describe, expect, it } from "vitest";
import type { CheckAnnotation } from "@/lib/scanner/check-run";
import {
  batchCheckAnnotations,
  sanitizeCheckAnnotation,
  truncateSummaryToBudget,
} from "./check-annotation-batcher";

function ann(
  path: string,
  line: number,
  level: CheckAnnotation["annotation_level"],
): CheckAnnotation {
  return {
    path,
    start_line: line,
    end_line: line,
    annotation_level: level,
    message: `${level} at ${path}:${line}`,
  };
}

describe("check-annotation-batcher (#2480)", () => {
  it("sanitizes inverted line ranges, relative paths, and secrets", () => {
    const cleaned = sanitizeCheckAnnotation({
      path: "./src\\app.ts",
      start_line: 20,
      end_line: 10,
      annotation_level: "failure",
      message: "Leaked ghp_1234567890abcdefghijklmnopqrstuvwx",
    });
    expect(cleaned.path).toBe("src/app.ts");
    expect(cleaned.start_line).toBe(20);
    expect(cleaned.end_line).toBe(20);
    expect(cleaned.message).not.toContain("ghp_1234567890abcdefghijklmnopqrstuvwx");
  });

  it("batches in chunks of 50 prioritizing failure over warning/notice and emits overflow notice", () => {
    const list: CheckAnnotation[] = [];
    for (let i = 1; i <= 60; i++) {
      list.push(ann("src/low.ts", i, "notice"));
    }
    list.push(ann("src/auth.ts", 5, "failure"));

    const res = batchCheckAnnotations(list, { maxBatchSize: 50, maxTotalAnnotations: 55 });
    expect(res.batches).toHaveLength(2);
    expect(res.batches[0]).toHaveLength(50);
    expect(res.batches[1]).toHaveLength(5);
    expect(res.batches[0]?.[0]?.annotation_level).toBe("failure");
    expect(res.overflowCount).toBe(6);
    expect(res.overflowNotice).toContain("6 lower-priority annotation(s) omitted");
  });

  it("truncates oversized summaries within the 64KB GitHub budget", () => {
    const huge = "a".repeat(70_000);
    const truncated = truncateSummaryToBudget(huge);
    expect(Buffer.byteLength(truncated, "utf8")).toBeLessThanOrEqual(65_535);
    expect(truncated).toContain("summary truncated");
  });
});
