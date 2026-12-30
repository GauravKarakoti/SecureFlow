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
