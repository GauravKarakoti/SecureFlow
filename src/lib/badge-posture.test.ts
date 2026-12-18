import { describe, expect, it } from "vitest";
import { NextRequest } from "next/server";
import {
  BADGE_DEFAULT_CACHE_CONTROL,
  buildConditionalBadgeResponse,
  computeSecurityGrade,
  escapeSvgXml,
  renderPostureBadgeSvg,
} from "./badge-posture";

describe("badge-posture (#2786)", () => {
  it("maps finding severity counts to security grades A+..F", () => {
    expect(computeSecurityGrade({ critical: 0, high: 0, medium: 0, low: 0 })).toBe("A+");
    expect(computeSecurityGrade({ critical: 0, high: 0, medium: 1, low: 2 })).toBe("A");
    expect(computeSecurityGrade({ critical: 0, high: 0, medium: 3, low: 0 })).toBe("B");
    expect(computeSecurityGrade({ critical: 0, high: 1, medium: 0, low: 0 })).toBe("C");
    expect(computeSecurityGrade({ critical: 0, high: 3, medium: 0, low: 0 })).toBe("D");
    expect(computeSecurityGrade({ critical: 1, high: 0, medium: 0, low: 0 })).toBe("F");
  });

  it("escapes XML characters in rendered SVG badges", () => {
    expect(escapeSvgXml(`<script>"a"&'b'`)).toBe("&lt;script&gt;&quot;a&quot;&amp;&apos;b&apos;");
    const svg = renderPostureBadgeSvg({
      label: `<sec>`,
      grade: "A+",
      style: "plastic",
    });
    expect(svg).toContain("&lt;sec&gt;");
    expect(svg).toContain("<linearGradient");
  });

  it("returns 304 Not Modified on matching ETag and 200 with SWR headers on miss", () => {
    const svg = renderPostureBadgeSvg({ grade: "A+" });
    const missReq = new NextRequest("https://secureflow.dev/api/badge/org/repo");
    const missRes = buildConditionalBadgeResponse({
      req: missReq,
      svg,
      unavailable: false,
      staleWhileRevalidateSeconds: 600,
    });
    expect(missRes.status).toBe(200);
    const etag = missRes.headers.get("ETag");
    expect(etag).toBeTruthy();
    expect(missRes.headers.get("Cache-Control")).toBe(
      `${BADGE_DEFAULT_CACHE_CONTROL}, stale-while-revalidate=600`,
    );

    const hitReq = new NextRequest("https://secureflow.dev/api/badge/org/repo", {
      headers: { "if-none-match": etag! },
    });
    const hitRes = buildConditionalBadgeResponse({
      req: hitReq,
      svg,
      unavailable: false,
    });
    expect(hitRes.status).toBe(304);
  });
});
