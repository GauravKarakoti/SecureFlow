/**
 * Sanitizes LLM-generated Markdown text before embedding it in GitHub PR comments (#2587).
 *
 * Outside fenced code blocks and inline code spans:
 * - Disarms `@user` and `@org/team` mentions using a zero-width space (`@\u200B...`)
 *   so model output never triggers unintended GitHub notifications.
 * - Drops raw HTML comments, dangerous element blocks (`<script>`, `<style>`, `<iframe>`, etc.),
 *   HTML tags (preserving inner text), and stray `<` tag openers that could break layout
 *   (such as unclosed `</details>`).
 * - Preserves only `https://` links while removing `javascript:`, `data:`, `vbscript:`,
 *   `http://`, and other non-HTTPS link targets.
 * - Preserves normal Markdown constructs (bulleted/numbered lists, bold, blockquotes,
 *   inline code spans, and fenced code blocks).
 */

import {
  enforceGithubCommentCharBudget,
  GITHUB_MAX_COMMENT_CHARS,
  GITHUB_STICKY_MARKER,
  stripSpoofedStickyMarkers,
  type StickyCommentSanitizeResult,
} from "./annotation-markdown-guard";

interface MarkdownSegment {
  kind: "code" | "text";
  value: string;
}

function isLineStart(text: string, index: number): boolean {
  return index === 0 || text[index - 1] === "\n";
}

function matchFencedCodeBlock(text: string, start: number): number {
  let cursor = start;
  let indent = 0;
  while (cursor < text.length && indent < 3 && (text[cursor] === " " || text[cursor] === "\t")) {
    cursor++;
    indent++;
  }
  if (text[cursor] !== "`") return -1;

  let fenceLen = 0;
  while (cursor + fenceLen < text.length && text[cursor + fenceLen] === "`") {
    fenceLen++;
  }
  if (fenceLen < 3) return -1;

  const firstNewline = text.indexOf("\n", cursor + fenceLen);
  if (firstNewline === -1) return -1;

  // CommonMark info strings on backtick fences cannot contain backticks.
  const infoString = text.slice(cursor + fenceLen, firstNewline);
  if (infoString.includes("`")) return -1;

  let lineStart = firstNewline + 1;
  while (lineStart < text.length) {
    const nextNewline = text.indexOf("\n", lineStart);
    const lineEnd = nextNewline === -1 ? text.length : nextNewline;
    const line = text.slice(lineStart, lineEnd).replace(/\r$/, "");
    const trimmed = line.replace(/^[ \t]{0,3}/, "");
    let closeTicks = 0;
    while (closeTicks < trimmed.length && trimmed[closeTicks] === "`") {
      closeTicks++;
    }
    if (closeTicks >= fenceLen && trimmed.slice(closeTicks).trim() === "") {
      return nextNewline === -1 ? text.length : nextNewline + 1;
    }
    if (nextNewline === -1) break;
    lineStart = nextNewline + 1;
  }

  return -1;
}

function matchInlineCodeSpan(text: string, start: number): number {
  let tickLen = 0;
  while (start + tickLen < text.length && text[start + tickLen] === "`") {
    tickLen++;
  }
  if (tickLen === 0) return -1;

  let cursor = start + tickLen;
  while (cursor < text.length) {
    // Do not allow an unclosed inline backtick to span across paragraph breaks.
    if (
      text[cursor] === "\n" &&
      (text[cursor + 1] === "\n" || text.slice(cursor, cursor + 3) === "\n\r\n")
    ) {
      return -1;
    }
    if (text[cursor] === "`") {
      let closeLen = 0;
      while (cursor + closeLen < text.length && text[cursor + closeLen] === "`") {
        closeLen++;
      }
      if (closeLen === tickLen && cursor > start + tickLen) {
        return cursor + closeLen;
      }
      cursor += closeLen;
      continue;
    }
    cursor++;
  }

  return -1;
}

function splitMarkdownCodeSegments(text: string): MarkdownSegment[] {
  const segments: MarkdownSegment[] = [];
  let textStart = 0;
  let i = 0;

  while (i < text.length) {
    if (isLineStart(text, i)) {
      const fenceEnd = matchFencedCodeBlock(text, i);
      if (fenceEnd > i) {
        if (i > textStart) {
          segments.push({ kind: "text", value: text.slice(textStart, i) });
        }
        segments.push({ kind: "code", value: text.slice(i, fenceEnd) });
        i = fenceEnd;
        textStart = i;
        continue;
      }
    }

    if (text[i] === "`") {
      const spanEnd = matchInlineCodeSpan(text, i);
      if (spanEnd > i) {
        if (i > textStart) {
          segments.push({ kind: "text", value: text.slice(textStart, i) });
        }
        segments.push({ kind: "code", value: text.slice(i, spanEnd) });
        i = spanEnd;
        textStart = i;
        continue;
      }
      // Skip past the entire unmatched run of backticks so we don't rescan inside it.
      while (i < text.length && text[i] === "`") {
        i++;
      }
      continue;
    }

    i++;
  }

  if (textStart < text.length) {
    segments.push({ kind: "text", value: text.slice(textStart) });
  }

  return segments;
}

/**
 * Returns a normalized `https://` URL if safe, or `null` if the URL uses any other scheme
 * (including `http:`, `javascript:`, `data:`, `vbscript:`, relative paths, or protocol-relative URLs).
 */
export function sanitizeHttpsUrl(rawUrl: string | null | undefined): string | null {
  if (!rawUrl || typeof rawUrl !== "string") return null;
  const stripped = rawUrl
    .trim()
    .replace(/^<|>$/g, "")
    .replace(/[\u0000-\u0020\u007F]+/g, "");
  if (!/^https:\/\/[^\s<>"'`]+$/i.test(stripped)) {
    return null;
  }
  return stripped;
}

function extractMarkdownLinkUrl(rawTarget: string): string {
  const trimmed = rawTarget.trim();
  if (trimmed.startsWith("<")) {
    const closeBracket = trimmed.indexOf(">");
    if (closeBracket > 1) {
      return trimmed.slice(1, closeBracket);
    }
  }
  const spaceIndex = trimmed.search(/\s/);
  return spaceIndex === -1 ? trimmed : trimmed.slice(0, spaceIndex);
}

function stripDangerousSchemesInText(value: string): string {
  return value
    .replace(/\b(?:javascript|vbscript|data):[^\s)\]<>"']*/gi, "[removed unsafe link]")
    .replace(/\bhttp:\/\/[^\s)\]<>"']*/gi, "[removed non-https link]");
}

function sanitizeProseSegment(text: string): string {
  let out = text;

  // 1. Convert <https://...> autolinks to plain https:// URLs and strip non-HTTPS <scheme:...> autolinks.
  out = out.replace(/<([a-zA-Z][a-zA-Z0-9+.-]*:[^\s<>]*)>/g, (_match, rawUrl: string) => {
    const safeUrl = sanitizeHttpsUrl(rawUrl);
    return safeUrl ?? "";
  });

  // 2. Sanitize Markdown inline links and images `[label](url)` / `![alt](url)`:
  //    allow only `https://` URLs; remove disallowed targets while keeping readable text.
  out = out.replace(
    /(!?)\[([^\]\n]*)\]\(([^()\n]*(?:\([^()\n]*\)[^()\n]*)*)\)/g,
    (_match, _bang: string, rawLabel: string, rawTarget: string) => {
      const candidateUrl = extractMarkdownLinkUrl(rawTarget);
      const safeUrl = sanitizeHttpsUrl(candidateUrl);
      const cleanLabel = stripDangerousSchemesInText(rawLabel).trim();
      if (safeUrl) {
        return `[${cleanLabel || safeUrl}](${safeUrl})`;
      }
      return cleanLabel;
    },
  );

  // 3. Drop reference-style link definitions pointing anywhere other than `https://`.
  out = out.replace(
    /^([ \t]{0,3}\[[^\]\n]+\]:[ \t]*)(\S+)(.*)$/gm,
    (fullLine, _prefix: string, rawUrl: string) => {
      return sanitizeHttpsUrl(rawUrl) ? fullLine : "";
    },
  );

  // 4. Drop raw HTML comments, active/container tags with their bodies, and any remaining HTML tags.
  out = out.replace(/<!--[\s\S]*?-->/g, "");
  out = out.replace(/<(script|style|iframe|object|embed|svg|math)\b[^>]*>[\s\S]*?<\/\1\s*>/gi, "");
  out = out.replace(/<\/?[a-zA-Z][a-zA-Z0-9-]*(?:[^<>]*)>/g, "");
  // Escape any leftover unclosed `<tag` fragment so malformed HTML cannot parse on GitHub.
  out = out.replace(/<(?=[a-zA-Z!/])/g, "&lt;");

  // 5. Remove bare non-https links (`javascript:`, `vbscript:`, `data:`, `http://`) in plain text.
  out = stripDangerousSchemesInText(out);

  // 6. Disarm `@user` and `@org/team` mentions (excluding emails & https:// URLs) via zero-width space.
  out = out.replace(
    /(https:\/\/[^\s<>)"'`]+)|(^|[^A-Za-z0-9._%+-])@([A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\/[A-Za-z0-9._-]+)?(?:\[bot\])?)/g,
    (_fullMatch, httpsUrl?: string, prefix?: string, handle?: string) => {
      if (httpsUrl) return httpsUrl;
      return `${prefix ?? ""}@\u200B${handle ?? ""}`;
    },
  );

  return out;
}

/**
 * Sanitizes model-generated PR comment strings (finding explanations, remediations,
 * types, and patch notes) against @mention notifications, raw HTML injection, and
 * unsafe/non-HTTPS links while keeping normal Markdown formatting intact (#2587).
 */
export function sanitizeModelCommentMarkdown(raw: string | null | undefined): string {
  if (!raw || typeof raw !== "string") return "";

  const segments = splitMarkdownCodeSegments(raw);
  return segments
    .map((segment) =>
      segment.kind === "code" ? segment.value : sanitizeProseSegment(segment.value),
    )
    .join("");
}

export function sanitizeStickyCommentBody(
  raw: string | null | undefined,
  options: { maxChars?: number; includeStickyMarker?: boolean } = {},
): StickyCommentSanitizeResult {
  const stripped = stripSpoofedStickyMarkers(raw ?? "");
  const sanitized = sanitizeModelCommentMarkdown(stripped.cleaned);
  const prefixed =
    options.includeStickyMarker === false
      ? sanitized
      : `${GITHUB_STICKY_MARKER}\n${sanitized}`;
  const budgeted = enforceGithubCommentCharBudget(
    prefixed,
    options.maxChars ?? GITHUB_MAX_COMMENT_CHARS,
  );
  return {
    body: budgeted.body,
    markerCountRemoved: stripped.removedCount,
    truncated: budgeted.truncated,
  };
}
