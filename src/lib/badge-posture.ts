/**
 * Dynamic SVG security posture badge renderer with ETag & SWR caching (#2786).
 */
import { NextRequest, NextResponse } from "next/server";
import { generateWeakEtag, matchesIfNoneMatch } from "@/lib/http/etag";

export type SecurityPostureGrade = "A+" | "A" | "B" | "C" | "D" | "F";
export type BadgeSvgStyle = "flat" | "plastic";

export interface PostureCounts {
  critical: number;
  high: number;
  medium: number;
  low: number;
}

export function escapeSvgXml(text: string): string {
  return text
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&apos;");
}

export function computeSecurityGrade(counts: PostureCounts): SecurityPostureGrade {
  if (counts.critical > 0) return "F";
  if (counts.high >= 3) return "D";
  if (counts.high > 0) return "C";
  if (counts.medium >= 3) return "B";
  if (counts.medium > 0 || counts.low > 0) return "A";
  return "A+";
}

const GRADE_COLORS: Record<SecurityPostureGrade, string> = {
  "A+": "#2ea44f",
  A: "#3fb950",
  B: "#d29922",
  C: "#db6d28",
  D: "#f85149",
  F: "#cf222e",
};

export function renderPostureBadgeSvg(input: {
  label?: string;
  grade: SecurityPostureGrade;
  style?: BadgeSvgStyle;
}): string {
  const label = escapeSvgXml(input.label ?? "security");
  const value = escapeSvgXml(input.grade);
  const color = GRADE_COLORS[input.grade];
  const style = input.style ?? "flat";
  const labelWidth = Math.max(54, label.length * 7 + 16);
  const valueWidth = Math.max(36, value.length * 8 + 16);
  const totalWidth = labelWidth + valueWidth;

  const gradient =
    style === "plastic"
      ? `<linearGradient id="g" x2="0" y2="100%"><stop offset="0" stop-color="#fff" stop-opacity=".2"/><stop offset="1" stop-opacity=".15"/></linearGradient>`
      : "";
  const overlay =
    style === "plastic"
      ? `<rect width="${totalWidth}" height="20" rx="3" fill="url(#g)"/>`
      : "";

  return `<svg xmlns="http://www.w3.org/2000/svg" width="${totalWidth}" height="20" role="img" aria-label="${label}: ${value}"><title>${label}: ${value}</title>${gradient}<rect width="${labelWidth}" height="20" fill="#555" rx="3"/><rect x="${labelWidth}" width="${valueWidth}" height="20" fill="${color}" rx="3"/>${overlay}<g fill="#fff" text-anchor="middle" font-family="Verdana,Geneva,sans-serif" font-size="11"><text x="${Math.round(labelWidth / 2)}" y="14">${label}</text><text x="${labelWidth + Math.round(valueWidth / 2)}" y="14">${value}</text></g></svg>`;
}

export const BADGE_DEFAULT_CACHE_CONTROL = "public, max-age=300, s-maxage=300";

export function buildConditionalBadgeResponse(input: {
  req: NextRequest;
  svg: string;
  unavailable: boolean;
  staleWhileRevalidateSeconds?: number;
}): NextResponse {
  if (input.unavailable) {
    return new NextResponse(input.svg, {
      status: 200,
      headers: {
        "Content-Type": "image/svg+xml",
        "Cache-Control": "no-store",
      },
    });
  }

  const cacheControl =
    typeof input.staleWhileRevalidateSeconds === "number" && input.staleWhileRevalidateSeconds > 0
      ? `${BADGE_DEFAULT_CACHE_CONTROL}, stale-while-revalidate=${Math.floor(input.staleWhileRevalidateSeconds)}`
      : BADGE_DEFAULT_CACHE_CONTROL;

  const etag = generateWeakEtag(input.svg);
  const ifNoneMatch = input.req.headers.get("if-none-match");

  if (matchesIfNoneMatch(ifNoneMatch, etag)) {
    return new NextResponse(null, {
      status: 304,
      headers: {
        ETag: etag,
        "Cache-Control": cacheControl,
      },
    });
  }

  return new NextResponse(input.svg, {
    status: 200,
    headers: {
      "Content-Type": "image/svg+xml",
      ETag: etag,
      "Cache-Control": cacheControl,
    },
  });
}
