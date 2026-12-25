import { describe, expect, it } from "vitest";
import { partitionCheckAnnotationsWithBudget } from "./check-annotation-batcher";
import { sanitizeStickyCommentBody } from "./sanitize-comment-markdown";

describe("annotation-markdown-guard", () => {
  it("partitions >50 check annotations into priority-ordered <=50 batches", () => {
    const annotations = Array.from({ length: 55 }, (_, i) => ({
      path: `src/file-${i}.ts`,
      start_line: 1,
      end_line: 1,
      annotation_level: (i === 54 ? "failure" : "notice") as "failure" | "notice",
      message: `Issue ${i} <script>alert(1)</script>`,
    }));

    const res = partitionCheckAnnotationsWithBudget(annotations);
    expect(res.batches).toHaveLength(2);
    expect(res.batches[0]).toHaveLength(50);
    expect(res.batches[1]).toHaveLength(5);
    expect(res.batches[0][0].annotation_level).toBe("failure");
    expect(res.batches[0][0].message).not.toContain("<script>");
  });

  it("sanitizes sticky comment markdown, strips spoofed markers, and enforces 65535-char cap", () => {
    const malicious = [
      "Hello @admin!",
      "<!-- secureflow-sticky -->",
      "<script>alert('xss')</script>",
      "javascript:alert(1)",
      "A".repeat(70_000),
    ].join("\n");

    const res = sanitizeStickyCommentBody(malicious, { maxChars: 65_535 });
    expect(res.markerCountRemoved).toBe(1);
    expect(res.truncated).toBe(true);
    expect(res.body.length).toBeLessThanOrEqual(65_535);
    expect(res.body.startsWith("<!-- secureflow-sticky -->")).toBe(true);
    expect(res.body).not.toContain("<script>");
    expect(res.body).toContain("@\u200Badmin");
  });
});
