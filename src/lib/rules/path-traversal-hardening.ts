import { computeDynamicFingerprint } from "@/lib/armor/fingerprint";
import { parseUnifiedPatch, addedLines } from "@/lib/armor/diff";
import type { FileChange, ScanFinding } from "@/lib/armor/scanner";

export interface PathTraversalHardeningFinding extends ScanFinding {
  ruleId: string;
}

const CODE_EXT_RE = /\.(?:[cm]?[jt]sx?|py|go|rb)$/i;
const USER_PATH_RE =
  /\b(?:req\.(?:query|body|params)|entry\.(?:path|fileName)|header\.name|filename|filePath|targetPath)\b/i;
const FS_SINK_RE =
  /\b(?:fs\.(?:readFile|readFileSync|writeFile|writeFileSync|createReadStream|createWriteStream|unlink)|path\.(?:join|resolve))\s*\(/;
const ZIP_SLIP_RE =
  /\b(?:unzipper|adm-zip|AdmZip|tar\.extract|yauzl)\b|\.(?:extractAllTo|extractEntryTo)\s*\(/i;
const GUARD_RE = /\b(?:startsWith\s*\([^)]*path\.sep|path\.basename\s*\()/;

export function analyzePathTraversalHardening(
  files: readonly FileChange[],
  repositoryId: string = "default-repo",
): PathTraversalHardeningFinding[] {
  const findings: PathTraversalHardeningFinding[] = [];

  for (const file of files) {
    if (!file.patch || !CODE_EXT_RE.test(file.filename)) continue;
    const lines = addedLines(parseUnifiedPatch(file.patch));
    const hasContainmentCheck = lines.some((l) => GUARD_RE.test(l.content));

    for (const line of lines) {
      const c = line.content;

      if (FS_SINK_RE.test(c) && USER_PATH_RE.test(c) && !hasContainmentCheck) {
        const fp = computeDynamicFingerprint(repositoryId, file.filename, "Vulnerability", c);
        findings.push({
          ruleId: "PATH_TRAVERSAL_UNBOUNDED_JOIN",
          type: "Vulnerability",
          severity: "HIGH",
          cwe: "CWE-22",
          confidence: "HIGH",
          description: `User-controlled path passed to filesystem/path operation without containment check: ${c.trim()}`,
          fileLocation: file.filename,
          codeSnippet: c,
          lineStart: line.number,
          lineEnd: line.number,
          dynamicFingerprint: fp.fingerprint,
          signatureVersion: fp.signatureVersion,
          matchedSignatures: ["PATH_TRAVERSAL_UNBOUNDED_JOIN"],
          remediation:
            "Canonicalize with path.resolve(baseDir, input) and verify resolved.startsWith(path.resolve(baseDir) + path.sep).",
        });
      }

      if (ZIP_SLIP_RE.test(c) && !hasContainmentCheck) {
        const fp = computeDynamicFingerprint(repositoryId, file.filename, "Vulnerability", c);
        findings.push({
          ruleId: "PATH_TRAVERSAL_ZIP_SLIP",
          type: "Vulnerability",
          severity: "CRITICAL",
          cwe: "CWE-22",
          confidence: "HIGH",
          description: `Archive extraction without Zip-Slip entry path canonicalization: ${c.trim()}`,
          fileLocation: file.filename,
          codeSnippet: c,
          lineStart: line.number,
          lineEnd: line.number,
          dynamicFingerprint: fp.fingerprint,
          signatureVersion: fp.signatureVersion,
          matchedSignatures: ["PATH_TRAVERSAL_ZIP_SLIP"],
          remediation:
            "Validate each archive entry target path stays strictly inside the extraction root before writing.",
        });
      }
    }
  }

  return findings;
}
