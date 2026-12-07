import { createHash } from "node:crypto";

export type HunkChangeStatus = "UNCHANGED" | "MODIFIED" | "ADDED";

export interface HashedDiffHunk {
  filename: string;
  hunkIndex: number;
  startLine: number;
  hash: string;
  byteLength: number;
  estimatedTokens: number;
  rawHunk: string;
}

export interface ClassifiedDiffHunk extends HashedDiffHunk {
  status: HunkChangeStatus;
}

export interface IncrementalDiffPlan {
  keepHunks: ClassifiedDiffHunk[];
  skipHunks: ClassifiedDiffHunk[];
  savedBytes: number;
  savedTokens: number;
  totalHunks: number;
}

const HUNK_HEADER_RE = /^@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@/;

function normalizeHunkBody(bodyLines: readonly string[]): string {
  return bodyLines.map((l) => l.replace(/\r$/, "")).join("\n");
}

export function extractPatchHunkHashes(filename: string, patch: string): HashedDiffHunk[] {
  if (!patch || !patch.trim()) return [];

  const lines = patch.replace(/\r\n?/g, "\n").split("\n");
  const hunks: HashedDiffHunk[] = [];

  let currentHeader: string | null = null;
  let currentStartLine = 1;
  let currentBody: string[] = [];

  function flush() {
    if (currentHeader === null) return;
    const normalizedBody = normalizeHunkBody(currentBody);
    const hash = createHash("sha256")
      .update(`${filename}\0${normalizedBody}`)
      .digest("hex");
    const rawHunk = `${currentHeader}\n${currentBody.join("\n")}`;
    const byteLength = Buffer.byteLength(rawHunk, "utf8");
    hunks.push({
      filename,
      hunkIndex: hunks.length,
      startLine: currentStartLine,
      hash,
      byteLength,
      estimatedTokens: Math.max(1, Math.ceil(rawHunk.length / 4)),
      rawHunk,
    });
    currentHeader = null;
    currentBody = [];
  }

  for (const line of lines) {
    const match = HUNK_HEADER_RE.exec(line);
    if (match) {
      flush();
      currentHeader = line;
      currentStartLine = Number(match[2] ?? 1);
      currentBody = [];
      continue;
    }

    if (currentHeader !== null) {
      if (line.startsWith("diff --git ") || line.startsWith("--- ") || line.startsWith("+++ ")) {
        flush();
        continue;
      }
      currentBody.push(line);
    }
  }

  flush();

  if (hunks.length === 0 && lines.some((l) => l.startsWith("+") || l.startsWith("-"))) {
    const normalizedBody = normalizeHunkBody(lines);
    const hash = createHash("sha256")
      .update(`${filename}\0${normalizedBody}`)
      .digest("hex");
    const byteLength = Buffer.byteLength(normalizedBody, "utf8");
    hunks.push({
      filename,
      hunkIndex: 0,
      startLine: 1,
      hash,
      byteLength,
      estimatedTokens: Math.max(1, Math.ceil(normalizedBody.length / 4)),
      rawHunk: normalizedBody,
    });
  }

  return hunks;
}

export function compareHunkHashes(
  currentHunks: readonly HashedDiffHunk[],
  previousHashesByFile: ReadonlyMap<string, readonly string[]> | Readonly<Record<string, readonly string[]>>,
): IncrementalDiffPlan {
  const getPriorHashes = (filename: string): readonly string[] | undefined => {
    if (previousHashesByFile instanceof Map) {
      return previousHashesByFile.get(filename);
    }
    return (previousHashesByFile as Record<string, readonly string[]>)[filename];
  };

  const keepHunks: ClassifiedDiffHunk[] = [];
  const skipHunks: ClassifiedDiffHunk[] = [];
  let savedBytes = 0;
  let savedTokens = 0;

  for (const hunk of currentHunks) {
    const prior = getPriorHashes(hunk.filename);
    if (!prior || prior.length === 0) {
      keepHunks.push({ ...hunk, status: "ADDED" });
      continue;
    }

    if (prior.includes(hunk.hash)) {
      const classified: ClassifiedDiffHunk = { ...hunk, status: "UNCHANGED" };
      skipHunks.push(classified);
      savedBytes += hunk.byteLength;
      savedTokens += hunk.estimatedTokens;
    } else {
      keepHunks.push({ ...hunk, status: "MODIFIED" });
    }
  }

  return {
    keepHunks,
    skipHunks,
    savedBytes,
    savedTokens,
    totalHunks: currentHunks.length,
  };
}
