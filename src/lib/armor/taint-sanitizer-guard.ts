export type SanitizerBypassCode =
  | "SHELL_WRAPPER_BYPASS"
  | "INCOMPLETE_HTML_ESCAPE"
  | "BLACKLIST_SANITIZER_BYPASS"
  | "WEAK_PATH_NORMALIZATION";

export interface SanitizerBypassDetection {
  bypassDetected: boolean;
  codes: SanitizerBypassCode[];
  reasons: string[];
  scorePenalty: number;
}

export interface InterProceduralTaintMap {
  taintedVars: Set<string>;
  hopDepthByVar: Map<string, number>;
}

const DIRECT_UNTRUSTED_RE =
  /\b(?:req\.(?:query|body|params|headers|cookies)|request\.(?:json|text|nextUrl)|searchParams\.get|process\.argv|userInput|input)\b/;

const BYPASS_PATTERNS: ReadonlyArray<{
  code: SanitizerBypassCode;
  regex: RegExp;
  reason: string;
  penalty: number;
}> = [
  {
    code: "SHELL_WRAPPER_BYPASS",
    regex:
      /\b(?:execFile|execFileSync|spawn|spawnSync)\s*\(\s*['"`](?:\/bin\/)?(?:sh|bash|zsh|cmd|powershell)['"`]\s*,\s*\[\s*['"`](?:-c|\/c|-Command)['"`]/i,
    reason:
      "Shell interpreter wrapper (-c / /c) re-introduces command injection despite execFile/spawn.",
    penalty: 25,
  },
  {
    code: "INCOMPLETE_HTML_ESCAPE",
    regex: /\.replace\(\s*['"`]<['"`]\s*,/,
    reason:
      "Single-character string replace('<', ...) misses quotes, ampersands, and multiple occurrences.",
    penalty: 18,
  },
  {
    code: "BLACKLIST_SANITIZER_BYPASS",
    regex: /\.replace\(\s*\/[^/]*(?:select|union|drop|script|onerror)[^/]*\/[a-z]*\s*,/i,
    reason:
      "Naive keyword blacklist replacement can be trivially bypassed with nested or mixed-case tokens.",
    penalty: 20,
  },
  {
    code: "WEAK_PATH_NORMALIZATION",
    regex: /\.replace\(\s*['"`]\.\.\/['"`]\s*,/,
    reason:
      "Replacing literal '../' without canonical path.resolve() boundary check leaves traversal bypasses open.",
    penalty: 15,
  },
];

/**
 * Inspects a single code line (or joined snippet) for sanitizer-bypass anti-patterns
 * such as `execFile("sh", ["-c", ...])`, single-occurrence HTML escaping, or naive blacklists.
 */
export function detectSanitizerBypassVectors(codeSnippet: string): SanitizerBypassDetection {
  if (!codeSnippet || !codeSnippet.trim()) {
    return {
      bypassDetected: false,
      codes: [],
      reasons: [],
      scorePenalty: 0,
    };
  }

  const codes: SanitizerBypassCode[] = [];
  const reasons: string[] = [];
  let scorePenalty = 0;

  for (const rule of BYPASS_PATTERNS) {
    if (rule.regex.test(codeSnippet)) {
      codes.push(rule.code);
      reasons.push(rule.reason);
      scorePenalty += rule.penalty;
    }
  }

  return {
    bypassDetected: codes.length > 0,
    codes,
    reasons,
    scorePenalty: Math.min(40, scorePenalty),
  };
}

/**
 * Propagates taint across variable assignments, destructuring, and helper-wrapper
 * invocations across consecutive diff lines (up to `maxHops` multi-hop assignments).
 */
export function propagateInterProceduralTaint(
  lines: readonly string[],
  maxHops: number = 4,
): InterProceduralTaintMap {
  const taintedVars = new Set<string>();
  const hopDepthByVar = new Map<string, number>();

  for (let pass = 0; pass < Math.max(1, maxHops); pass++) {
    let addedInPass = false;

    for (const rawLine of lines) {
      const line = rawLine.trim();
      if (!line) continue;

      // Destructuring: const { a, b } = req.body / taintedObj
      const destructureMatch = line.match(/\b(?:const|let|var)\s+\{\s*([^}]+)\s*\}\s*=\s*(.+)/);
      if (destructureMatch) {
        const rhs = destructureMatch[2]!;
        const directHit = DIRECT_UNTRUSTED_RE.test(rhs);
        let maxRhsHop = directHit ? 0 : -1;
        if (!directHit) {
          for (const v of taintedVars) {
            if (new RegExp(`\\b${v}\\b`).test(rhs)) {
              maxRhsHop = Math.max(maxRhsHop, hopDepthByVar.get(v) ?? 1);
            }
          }
        }
        if (maxRhsHop >= 0) {
          const names = destructureMatch[1]!
            .split(",")
            .map((part) => {
              const colonSplit = part.split(":");
              const candidate = (colonSplit[1] ?? colonSplit[0] ?? "").split("=")[0]?.trim() ?? "";
              return /^[A-Za-z_$][\w$]*$/.test(candidate) ? candidate : "";
            })
            .filter(Boolean);
          for (const name of names) {
            if (!taintedVars.has(name)) {
              taintedVars.add(name);
              hopDepthByVar.set(name, maxRhsHop + 1);
              addedInPass = true;
            }
          }
        }
      }

      // Single assignment / helper call propagation: const cmd = buildCmd(req.query.cmd)
      const assignMatch = line.match(/\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(.+)/);
      if (assignMatch) {
        const targetVar = assignMatch[1]!;
        const rhs = assignMatch[2]!;
        const directHit = DIRECT_UNTRUSTED_RE.test(rhs);
        let rhsHop = directHit ? 0 : -1;
        if (!directHit) {
          for (const v of taintedVars) {
            if (new RegExp(`\\b${v}\\b`).test(rhs)) {
              rhsHop = Math.max(rhsHop, hopDepthByVar.get(v) ?? 1);
            }
          }
        }
        if (rhsHop >= 0 && !taintedVars.has(targetVar)) {
          taintedVars.add(targetVar);
          hopDepthByVar.set(targetVar, rhsHop + 1);
          addedInPass = true;
        }
      }
    }

    if (!addedInPass) break;
  }

  return { taintedVars, hopDepthByVar };
}

/**
 * Evaluates inter-procedural hop count and sanitizer-bypass posture for a finding.
 */
export function scoreInterProceduralTaintPath(input: {
  codeSnippet?: string | null;
  confidenceReason?: string | null;
  matchedSignatures?: readonly string[];
}): {
  bypassDetected: boolean;
  bypassReasons: string[];
  scoreBoost: number;
} {
  const bypass = detectSanitizerBypassVectors(input.codeSnippet ?? "");
  const isMultiHop =
    /tainted variable|inter-procedural|bypass/i.test(input.confidenceReason ?? "") ||
    (input.matchedSignatures?.some((s) => s.includes("bypass")) ?? false);

  return {
    bypassDetected: bypass.bypassDetected,
    bypassReasons: bypass.reasons,
    scoreBoost: Math.min(35, bypass.scorePenalty + (isMultiHop ? 10 : 0)),
  };
}
