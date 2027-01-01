import type { FileChange, ScanFinding } from "@/lib/armor/scanner";

/**
 * Rule runner input accepting core {@link FileChange} entries plus optional
 * GitHub/diff metadata (`status`, `additions`, `deletions`) passed by callers or tests.
 */
export type RuleFileChange = FileChange & {
  status?: string;
  additions?: number;
  deletions?: number;
};

interface LegacyFindingLocation {
  file?: string;
  line?: number;
  lineNumber?: number;
}

/** Returns true when a changed file entry explicitly carries GitHub's `"removed"` status. */
export function isRemovedFileChange(file: RuleFileChange): boolean {
  return file.status === "removed";
}

/** Extracts the file identifier from a finding, tolerating legacy fields until #2855 lands. */
export function getFindingFileLocation(finding: ScanFinding): string {
  const legacy = finding as ScanFinding & LegacyFindingLocation;
  return finding.fileLocation || legacy.file || "";
}

/** Builds a `file:line` deduplication key from canonical `ScanFinding` or legacy fields. */
export function getFindingLocationKey(finding: ScanFinding): string {
  const legacy = finding as ScanFinding & LegacyFindingLocation;
  const file = finding.fileLocation || legacy.file || "";
  const line = finding.lineStart ?? legacy.line ?? legacy.lineNumber ?? 0;
  return `${file}:${line}`;
}

/**
 * Replaces single-line quoted literals (and optional `//` comments outside quotes)
 * in linear time without backtracking regexes so brace/paren counters stay O(N).
 */
export function stripQuotedLiterals(
  line: string,
  options: {
    quotes?: readonly string[];
    preserveEmptyQuotes?: boolean;
    stripLineComments?: boolean;
  } = {},
): string {
  const quoteSet = new Set(options.quotes ?? ["'", '"']);
  const preserve = options.preserveEmptyQuotes ?? false;
  const stripComments = options.stripLineComments ?? false;

  let out = "";
  for (let i = 0; i < line.length; i++) {
    const ch = line[i]!;
    if (stripComments && ch === "/" && line[i + 1] === "/") {
      break;
    }
    if (quoteSet.has(ch)) {
      let j = i + 1;
      let closed = false;
      while (j < line.length) {
        const cur = line[j]!;
        if (cur === "\\") {
          j += 2;
          continue;
        }
        if (cur === ch) {
          closed = true;
          break;
        }
        j++;
      }
      if (closed) {
        out += preserve ? `${ch}${ch}` : "";
        i = j;
        continue;
      }
    }
    out += ch;
  }
  return out;
}
