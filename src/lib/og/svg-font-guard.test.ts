import { describe, expect, it, vi } from "vitest";
import {
  containsActiveSvgMarkupVector,
  containsSvgInjectionVector,
  detectFontFormat,
  escapeSvgText,
  renderSafeHeistSvgMarkup,
  validateFontBinaryPayload,
} from "./svg-font-guard";
import { parseHeistCardParams, renderSafeHeistCardSvg } from "./heist-card";
import { ORBITRON_REGULAR, loadFontWithFallbackAudit, resetFontCache } from "./fonts";

describe("SVG-injection-safe OpenGraph heist-card renderer & font-fallback verifier", () => {
  it("detects SVG/XSS injection vectors and neutralizes them via escapeSvgText", () => {
    const payload = '<script>alert(1)</script><foreignObject onload="fetch(1)">';
    expect(containsSvgInjectionVector(payload)).toBe(true);
    expect(containsSvgInjectionVector("SecureFlow Repo v2")).toBe(false);

    const escaped = escapeSvgText(payload);
    expect(escaped).not.toContain("<script");
    expect(escaped).not.toContain("<foreignObject");
    expect(escaped).toContain("&lt;script&gt;alert(1)&lt;/script&gt;");
  });

  it("renders a valid 1200x630 SVG heist card with all user parameters XML-escaped", () => {
    const searchParams = new URLSearchParams({
      project: 'acme/<img src=x onerror="alert(1)">',
      alias: "agent&admin",
      score: "94",
      rank: "S",
      findings: "3",
      stolen: "$0",
      theme: "glitch",
      timestamp: "2026-12-29T12:00:00Z",
    });

    const parsed = parseHeistCardParams(searchParams);
    const svg = renderSafeHeistCardSvg(parsed);

    expect(svg.startsWith("<svg ")).toBe(true);
    expect(svg.endsWith("</svg>")).toBe(true);
    expect(svg).toContain('width="1200" height="630"');
    expect(svg).toContain("SCORE 94");
    expect(svg).toContain("FINDINGS: 3");
    expect(svg).not.toContain("<img");
    expect(containsActiveSvgMarkupVector(svg)).toBe(false);
  });

  it("renders direct SVG markup cleanly across themes with score clamping", () => {
    const svg = renderSafeHeistSvgMarkup({
      project: "Safe<Project>",
      alias: 'The "Architect"',
      score: 140,
      theme: "heist",
      timestamp: "Dec 29, 2026",
    });
    expect(svg).toContain("SCORE 100");
    expect(svg).toContain("Safe&lt;Project&gt;");
    expect(svg).toContain("OPERATOR: The &quot;Architect&quot;");
  });

  it("identifies TTF/OTF/WOFF/WOFF2 magic headers and rejects HTML/SVG/empty font payloads", () => {
    const ttf = new Uint8Array([0x00, 0x01, 0x00, 0x00, 0x00, 0x10]);
    const otf = new Uint8Array([0x4f, 0x54, 0x54, 0x4f, 0x00, 0x0c]);
    const woff = new Uint8Array([0x77, 0x4f, 0x46, 0x46, 0x00, 0x01]);
    const woff2 = new Uint8Array([0x77, 0x4f, 0x46, 0x32, 0x00, 0x01]);

    expect(detectFontFormat(ttf)).toBe("ttf");
    expect(detectFontFormat(otf)).toBe("otf");
    expect(detectFontFormat(woff)).toBe("woff");
    expect(detectFontFormat(woff2)).toBe("woff2");

    expect(validateFontBinaryPayload(ttf.buffer, { requireKnownMagic: true }).valid).toBe(true);
    expect(validateFontBinaryPayload(new ArrayBuffer(0)).valid).toBe(false);

    const htmlBuf = Buffer.from("<!DOCTYPE html><html>404</html>");
    const htmlAb = htmlBuf.buffer.slice(
      htmlBuf.byteOffset,
      htmlBuf.byteOffset + htmlBuf.byteLength,
    );
    expect(validateFontBinaryPayload(htmlAb).valid).toBe(false);
  });

  it("falls back to CDN when disk font contains HTML error bytes and audits font format", async () => {
    resetFontCache();
    const validTtf = Buffer.from([0x00, 0x01, 0x00, 0x00, 0x00, 0x0f, 0x4f, 0x53]);
    const deps = {
      readFile: vi.fn(async () => Buffer.from("<html>proxy error</html>")),
      fetch: vi.fn(async () => new Response(validTtf, { status: 200 })),
      resolvePaths: (fileName: string) => [`/app/public/fonts/${fileName}`],
    };

    const result = await loadFontWithFallbackAudit(ORBITRON_REGULAR, deps, {
      requireKnownMagic: true,
    });
    expect(result.source).toBe("cdn-fallback");
    expect(result.validation.valid).toBe(true);
    expect(result.validation.format).toBe("ttf");
    expect(deps.fetch).toHaveBeenCalledTimes(1);
    resetFontCache();
  });
});
