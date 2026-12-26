/**
 * Deterministic Mass Assignment Rules (#3191)
 *
 * Detects unfiltered request bodies (`req.body`, `request.json()`, `request.data`, etc.)
 * passed directly or via object/kwargs spread into ORM/ODM create and update calls (CWE-915):
 *
 * 1. `SEC_MASS_ASSIGNMENT_NODE` (`CWE-915`):
 *    - Prisma (`prisma.<model>.create/update/upsert/createMany/updateMany`)
 *    - Sequelize (`<Model>.create/update/bulkCreate`, `<instance>.update/set`)
 *    - Mongoose (`<Model>.create/findOneAndUpdate/findByIdAndUpdate/updateOne/updateMany`, `new <Model>(...)`)
 *    Suppresses when an allowlist filter (`pick`, `_.pick`, Zod `.parse`/`.safeParse`,
 *    Valibot/Yup/Joi validation) or explicit DTO field mapping is applied first.
 *
 * 2. `SEC_MASS_ASSIGNMENT_PYTHON` (`CWE-915`):
 *    - Django (`Model.objects.create(**request.data)`, `.update(**request.data)`, `update_or_create`)
 *    - FastAPI / SQLAlchemy (`Model(**request.json())`, `Model(**data)` where `data = await request.json()`)
 *    Suppresses when validated serializer fields (`validated_data` without `__all__`),
 *    Pydantic `.model_dump()`, Marshmallow `schema.load()`, or explicit key allowlisting is used.
 */

import { parseUnifiedPatch } from "@/lib/armor/diff";
import { computeDynamicFingerprint, computeFingerprint } from "@/lib/armor/fingerprint";
import type { FileChange, ScanFinding } from "@/lib/armor/scanner";
import { createRuleDisableFilter } from "./disable-resolver";

export const MASS_ASSIGNMENT_RULE_IDS = {
  NODE_MASS_ASSIGNMENT: "SEC_MASS_ASSIGNMENT_NODE",
  PYTHON_MASS_ASSIGNMENT: "SEC_MASS_ASSIGNMENT_PYTHON",
} as const;

export type MassAssignmentRuleId =
  (typeof MASS_ASSIGNMENT_RULE_IDS)[keyof typeof MASS_ASSIGNMENT_RULE_IDS];

export interface MassAssignmentRuleOptions {
  enabled?: boolean;
  disabledRules?: readonly string[];
  repositoryId?: string;
}

interface ExtractedSource {
  text: string;
  addedLineNumbers: Set<number> | null;
}

const JS_TS_FILE_RE = /\.(?:[cm]?[jt]sx?)$/i;
const PY_FILE_RE = /\.pyw?$/i;

const NODE_RAW_SOURCE_EXPR =
  "(?:req\\.body|request\\.body|ctx\\.request\\.body|(?:await\\s+)?(?:req|request|c\\.req)\\.json\\s*\\(\\s*\\))";
const NODE_RAW_SOURCE_RE = new RegExp(`\\b${NODE_RAW_SOURCE_EXPR}(?!\\s*\\.)`, "g");

const NODE_ALLOWLIST_FILTER_RE =
  /\b(?:pick|omitBy)\s*\(|\._\.pick\s*\(|\b(?:z\.object|zod|yup|joi)\b|\.(?:parse|safeParse|validate|validateSync|parseAsync)\s*\(/i;

const PYTHON_RAW_SOURCE_RE =
  /(?:await\s+)?request\.(?:json\s*\(\s*\)|get_json\s*\(\s*\)|data\b|POST(?:\.dict\s*\(\s*\)|\b))/;
const PYTHON_ALLOWLIST_FILTER_RE =
  /\b(?:validated_data|model_dump\s*\(|get_valid_filename|schema\.load\s*\(|ALLOWED_FIELDS)\b/;

function lineNumberAt(text: string, offset: number): number {
  let line = 1;
  const limit = Math.min(offset, text.length);
  for (let i = 0; i < limit; i++) {
    if (text.charCodeAt(i) === 10) line++;
  }
  return line;
}

function escapeRegExp(text: string): string {
  return text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function isCommentLine(line: string): boolean {
  const t = line.trim();
  return !t || t.startsWith("//") || t.startsWith("/*") || t.startsWith("*") || t.startsWith("#");
}

function extractSourceAndAddedLines(file: FileChange): ExtractedSource {
  if (file.content && file.content.trim()) {
    return { text: file.content.replace(/\r\n/g, "\n"), addedLineNumbers: null };
  }
  const patch = file.patch ?? "";
  if (!patch.trim()) return { text: "", addedLineNumbers: null };

  if (patch.includes("@@")) {
    const parsed = parseUnifiedPatch(patch);
    const added = new Set<number>();
    const byLine = new Map<number, string>();
    let maxLine = 0;
    for (const line of parsed.lines) {
      byLine.set(line.number, line.content);
      if (line.number > maxLine) maxLine = line.number;
      if (line.kind === "added") {
        added.add(line.number);
      }
    }
    const lines: string[] = [];
    for (let i = 1; i <= maxLine; i++) {
      lines.push(byLine.get(i) ?? "");
    }
    return { text: lines.join("\n"), addedLineNumbers: added.size > 0 ? added : null };
  }

  const rawLines = patch.replace(/\r\n/g, "\n").split("\n");
  const hasDiffMarkers = rawLines.some(
    (l) =>
      (l.startsWith("+") && !l.startsWith("+++")) || (l.startsWith("-") && !l.startsWith("---")),
  );
  if (hasDiffMarkers) {
    const kept: string[] = [];
    const added = new Set<number>();
    let ln = 1;
    for (const line of rawLines) {
      if (line.startsWith("+++") || line.startsWith("---")) continue;
      if (line.startsWith("+")) {
        kept.push(line.slice(1));
        added.add(ln);
        ln++;
      } else if (!line.startsWith("-")) {
        kept.push(line.startsWith(" ") ? line.slice(1) : line);
        ln++;
      }
    }
    return { text: kept.join("\n"), addedLineNumbers: added };
  }

  return { text: patch.replace(/\r\n/g, "\n"), addedLineNumbers: null };
}

function extractBalancedParenSpan(
  text: string,
  searchStart: number,
): {
  body: string;
  endIdx: number;
} {
  const openIdx = text.indexOf("(", searchStart);
  if (openIdx < 0 || openIdx - searchStart > 120) {
    return { body: "", endIdx: searchStart };
  }

  let depth = 0;
  let inSingle = false;
  let inDouble = false;
  let inTemplate = false;
  const maxEnd = Math.min(text.length, openIdx + 3000);

  for (let i = openIdx; i < maxEnd; i++) {
    const ch = text[i]!;
    const prev = i > 0 ? text[i - 1] : "";
    if (prev !== "\\") {
      if (ch === "'" && !inDouble && !inTemplate) inSingle = !inSingle;
      else if (ch === '"' && !inSingle && !inTemplate) inDouble = !inDouble;
      else if (ch === "`" && !inSingle && !inDouble) inTemplate = !inTemplate;
    }
    if (inSingle || inDouble || inTemplate) continue;
    if (ch === "(") depth++;
    else if (ch === ")") {
      depth--;
      if (depth === 0) {
        return { body: text.slice(openIdx + 1, i), endIdx: i };
      }
    }
  }

  return { body: text.slice(openIdx + 1, maxEnd), endIdx: maxEnd };
}

function isRangeAdded(lineStart: number, lineEnd: number, added: Set<number> | null): boolean {
  if (!added) return true;
  for (let ln = lineStart; ln <= lineEnd; ln++) {
    if (added.has(ln)) return true;
  }
  return false;
}

function buildRemediation(stack: "node" | "python"): string {
  if (stack === "node") {
    return [
      "Filter request inputs with an explicit schema parser (such as Zod) or `pick` allowlist before writing to ORM/ODM models so protected fields (`role`, `isAdmin`) cannot be mass-assigned:",
      "```ts",
      "const UpdateUserSchema = z.object({ name: z.string(), bio: z.string().optional() });",
      "const safeData = UpdateUserSchema.parse(req.body);",
      "await prisma.user.update({ where: { id }, data: safeData });",
      "```",
    ].join("\n");
  }

  return [
    "Explicitly allowlist permitted fields (e.g., DRF serializer `fields = [...]` + `serializer.validated_data` or Pydantic `.model_dump()`) instead of unpacking raw request data:",
    "```python",
    "ALLOWED_FIELDS = {'name', 'email'}",
    "payload = {k: v for k, v in request.data.items() if k in ALLOWED_FIELDS}",
    "UserProfile.objects.create(**payload)",
    "```",
  ].join("\n");
}

function makeFinding(params: {
  ruleId: MassAssignmentRuleId;
  stack: "node" | "python";
  sink: string;
  sourceExpr: string;
  fileLocation: string;
  lineStart: number;
  lineEnd: number;
  codeSnippet: string;
  repositoryId: string;
}): ScanFinding {
  const remediation = buildRemediation(params.stack);
  const sigInput = `${params.ruleId}:${params.sink}:${params.sourceExpr}`;

  return {
    type: "Mass Assignment",
    category: "access-control",
    severity: "HIGH",
    confidence: "HIGH",
    confidenceReason: `Deterministic CWE-915 mass assignment rule (sink=${params.sink}, source=${params.sourceExpr})`,
    fileLocation: params.fileLocation,
    lineStart: params.lineStart,
    lineEnd: params.lineEnd,
    codeSnippet: params.codeSnippet,
    description: `[${params.ruleId}] (CWE-915) Unfiltered request source \`${params.sourceExpr}\` flows into model persistence sink \`${params.sink}\` in \`${params.fileLocation}\`, allowing attackers to overwrite protected fields such as \`isAdmin\` or \`role\`.\n\n${remediation}`,
    remediation,
    guidance: remediation,
    cwe: "CWE-915",
    matchedSignatures: [params.ruleId, "CWE-915"],
    complianceTags: ["CWE-915", "MASS_ASSIGNMENT"],
    fingerprint: computeFingerprint(
      params.repositoryId,
      params.fileLocation,
      "Mass Assignment",
      sigInput,
    ),
    dynamicFingerprint: computeDynamicFingerprint(
      params.repositoryId,
      params.fileLocation,
      "Mass Assignment",
      sigInput,
    ).fingerprint,
  };
}

function inspectNodeMassAssignment(
  filename: string,
  text: string,
  addedLineNumbers: Set<number> | null,
  repositoryId: string,
): ScanFinding[] {
  const findings: ScanFinding[] = [];
  const lines = text.split("\n");

  // Track unfiltered request-body alias variables (e.g. `const input = await req.json()`, `const body = req.body`)
  const taintedVars = new Map<string, string>();
  const assignRe = /\b(?:const|let|var)\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*([^\r\n;]+)/g;
  let assignMatch: RegExpExecArray | null;
  while ((assignMatch = assignRe.exec(text)) !== null) {
    const varName = assignMatch[1]!;
    const rhs = assignMatch[2]!.trim();
    if (NODE_ALLOWLIST_FILTER_RE.test(rhs)) {
      taintedVars.delete(varName);
      continue;
    }
    NODE_RAW_SOURCE_RE.lastIndex = 0;
    const rawM = NODE_RAW_SOURCE_RE.exec(rhs);
    if (rawM && !/\.json\(\)\.[A-Za-z]/.test(rhs)) {
      taintedVars.set(varName, rawM[0]);
    }
  }

  const taintedVarList = Array.from(taintedVars.keys());
  const taintedVarRegex =
    taintedVarList.length > 0
      ? new RegExp(`(?:\\.\\.\\.)?\\b(${taintedVarList.map(escapeRegExp).join("|")})\\b(?!\\s*\\.)`)
      : null;

  const findUnfilteredSource = (callBody: string): string | null => {
    // Allowlist applied inline clears the call expression
    if (NODE_ALLOWLIST_FILTER_RE.test(callBody)) {
      // Check if an outer spread mixes unfiltered `...req.body` alongside pick/parse
      if (!/\.\.\.\s*(?:req\.body|request\.body|ctx\.request\.body)/.test(callBody)) {
        return null;
      }
    }

    // Direct spread: ...req.body / ...request.body / ...ctx.request.body / ...bodyVar
    const directSpread = /\.\.\.\s*((?:req|request|ctx\.request)\.body)\b/.exec(callBody);
    if (directSpread) {
      return `...${directSpread[1]}`;
    }

    // Direct whole-object source (e.g. `data: req.body`, `Model.create(req.body)`, `Model.findOneAndUpdate(filter, req.body)`)
    const wholeSourceRegex = new RegExp(
      `(?:^|[:,(\\s])((?:await\\s+)?(?:req|request|c\\.req)\\.json\\s*\\(\\s*\\)|(?:req|request|ctx\\.request)\\.body)(?:\\s*[,)\\]}]|$)`,
    );
    const directWhole = wholeSourceRegex.exec(callBody);
    if (directWhole?.[1]) {
      return directWhole[1].trim();
    }

    if (taintedVarRegex) {
      // Match whole variable reference or spread `...var` (NOT `var.specificField`)
      const varSpreadOrWhole = new RegExp(
        `(?:\\.\\.\\.\\s*(${taintedVarList.map(escapeRegExp).join("|")})\\b|(?:^|[:,(\\s])(${taintedVarList.map(escapeRegExp).join("|")})(?:\\s*[,)\\]}]|$))`,
      );
      const tv = varSpreadOrWhole.exec(callBody);
      if (tv) {
        const name = tv[1] ?? tv[2]!;
        const origSource = taintedVars.get(name) ?? name;
        return tv[1] ? `...${name} (from ${origSource})` : `${name} (from ${origSource})`;
      }
    }

    return null;
  };

  // Detect Prisma, Sequelize, and Mongoose model write sinks:
  // - prisma.<model>.(create|update|upsert|createMany|updateMany)(...)
  // - <Model>.(create|update|bulkCreate|findOneAndUpdate|findByIdAndUpdate|updateOne|updateMany|set)(...)
  // - new <Model>(...)
  const sinkRegex =
    /(?:\bprisma\.[A-Za-z_][A-Za-z0-9_]*\.(?:create|update|upsert|createMany|updateMany)|\bnew\s+[A-Z][A-Za-z0-9_]*|\b[A-Za-z_][A-Za-z0-9_]*\.(?:findOneAndUpdate|findByIdAndUpdate|bulkCreate|updateOne|updateMany|create|update))\s*\(/g;

  let m: RegExpExecArray | null;
  while ((m = sinkRegex.exec(text)) !== null) {
    const rawSink = m[0].slice(0, -1).trim();
    const startLine = lineNumberAt(text, m.index);
    if (isCommentLine(lines[startLine - 1] ?? "")) continue;

    // Exclude crypto hashing (`.createHash(...).update(...)`), query builders, Array/DOM methods
    if (/\.createHash\b|document\.createElement|crypto\.|hash\./i.test(rawSink)) continue;
    // Require `Model` PascalCase or explicit `prisma.`/`mongoose`/db context for generic `.create`/`.update`
    if (
      /\.(?:create|update)$/.test(rawSink) &&
      !/^prisma\./.test(rawSink) &&
      !/^[A-Z]/.test(rawSink)
    ) {
      continue;
    }

    const span = extractBalancedParenSpan(text, m.index);
    const endLine = lineNumberAt(text, span.endIdx);
    if (!isRangeAdded(startLine, endLine, addedLineNumbers)) continue;

    const sourceExpr = findUnfilteredSource(span.body);
    if (!sourceExpr) continue;

    findings.push(
      makeFinding({
        ruleId: MASS_ASSIGNMENT_RULE_IDS.NODE_MASS_ASSIGNMENT,
        stack: "node",
        sink: rawSink,
        sourceExpr,
        fileLocation: filename,
        lineStart: startLine,
        lineEnd: endLine,
        codeSnippet: (lines[startLine - 1] ?? rawSink).trim(),
        repositoryId,
      }),
    );
  }

  return findings;
}

function inspectPythonMassAssignment(
  filename: string,
  text: string,
  addedLineNumbers: Set<number> | null,
  repositoryId: string,
): ScanFinding[] {
  const findings: ScanFinding[] = [];
  const lines = text.split("\n");

  // Track unfiltered alias variables: `data = await request.json()`, `payload = request.data`
  const taintedVars = new Map<string, string>();
  const pyAssignRe = /^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.+)$/gm;
  let am: RegExpExecArray | null;
  while ((am = pyAssignRe.exec(text)) !== null) {
    const varName = am[1]!;
    const rhs = am[2]!.trim();
    if (
      PYTHON_ALLOWLIST_FILTER_RE.test(rhs) ||
      (rhs.includes("{") && /\bfor\b/.test(rhs) && /\bin\b/.test(rhs))
    ) {
      taintedVars.delete(varName);
      continue;
    }
    const rawM = PYTHON_RAW_SOURCE_RE.exec(rhs);
    if (rawM) {
      taintedVars.set(varName, rawM[0].trim());
    }
  }

  // If serializer defines `fields = "__all__"`, mark `validated_data` unsafe? Standard safe check uses explicit fields.
  const hasExplicitSerializerMeta =
    /\bclass\s+Meta\b/.test(text) &&
    /\bfields\s*=\s*(?:\[|\()/.test(text) &&
    !/fields\s*=\s*["']__all__["']/.test(text);

  // Sinks: `Model.objects.create(**...)`, `Model.objects.filter(...).update(**...)`, `Model(**...)`
  const pySinkRegex =
    /\b([A-Z][A-Za-z0-9_]*\.objects(?:\.[a-z_]+\([^()]*\))?\.(?:create|update|update_or_create)|[A-Z][A-Za-z0-9_]*)\s*\(/g;

  let m: RegExpExecArray | null;
  while ((m = pySinkRegex.exec(text)) !== null) {
    const sink = m[1]!;
    const startLine = lineNumberAt(text, m.index);
    if (isCommentLine(lines[startLine - 1] ?? "")) continue;
    // Skip schema/serializer instantiation (`UserSerializer(...)`, `BaseModel`) and non-ORM classes unless `**request...` is present
    const span = extractBalancedParenSpan(text, m.index);
    const endLine = lineNumberAt(text, span.endIdx);
    if (!isRangeAdded(startLine, endLine, addedLineNumbers)) continue;

    if (PYTHON_ALLOWLIST_FILTER_RE.test(span.body) && !/\*\*\s*request\./.test(span.body)) {
      continue;
    }
    if (hasExplicitSerializerMeta && /\bvalidated_data\b/.test(span.body)) {
      continue;
    }

    let sourceExpr: string | null = null;
    const directKwargs =
      /\*\*\s*((?:await\s+)?request\.(?:json\s*\(\s*\)|get_json\s*\(\s*\)|data|POST(?:\.dict\s*\(\s*\))?))/.exec(
        span.body,
      );
    if (directKwargs?.[1]) {
      sourceExpr = `**${directKwargs[1].trim()}`;
    } else if (/\.objects\b/.test(sink)) {
      const defaultsDirect = /\bdefaults\s*=\s*(request\.(?:data|POST))\b/.exec(span.body);
      if (defaultsDirect?.[1]) {
        sourceExpr = defaultsDirect[1];
      }
    }

    if (!sourceExpr && taintedVars.size > 0) {
      for (const [varName, orig] of taintedVars.entries()) {
        const varKwargs = new RegExp(`\\*\\*\\s*${escapeRegExp(varName)}\\b`).exec(span.body);
        if (varKwargs) {
          sourceExpr = `**${varName} (from ${orig})`;
          break;
        }
      }
    }

    if (!sourceExpr) continue;

    findings.push(
      makeFinding({
        ruleId: MASS_ASSIGNMENT_RULE_IDS.PYTHON_MASS_ASSIGNMENT,
        stack: "python",
        sink,
        sourceExpr,
        fileLocation: filename,
        lineStart: startLine,
        lineEnd: endLine,
        codeSnippet: (lines[startLine - 1] ?? m[0]).trim(),
        repositoryId,
      }),
    );
  }

  return findings;
}

/**
 * Evaluates changed JS/TS and Python files for CWE-915 mass assignment sinks (#3191).
 */
export function runMassAssignmentRules(
  fileChanges: readonly FileChange[],
  options: MassAssignmentRuleOptions = {},
): ScanFinding[] {
  const filter = createRuleDisableFilter(
    {
      enabled: options.enabled,
      disabledRules: options.disabledRules ? [...options.disabledRules] : undefined,
    },
    "massAssignment",
  );

  if (filter.familyDisabled) {
    return [];
  }

  const repositoryId = options.repositoryId || "default-repo";
  const findings: ScanFinding[] = [];

  for (const file of fileChanges) {
    const isJsTs = JS_TS_FILE_RE.test(file.filename);
    const isPy = PY_FILE_RE.test(file.filename);
    if (!isJsTs && !isPy) continue;

    const { text, addedLineNumbers } = extractSourceAndAddedLines(file);
    if (!text.trim()) continue;

    if (isJsTs && !filter.isRuleDisabled(MASS_ASSIGNMENT_RULE_IDS.NODE_MASS_ASSIGNMENT)) {
      findings.push(
        ...inspectNodeMassAssignment(file.filename, text, addedLineNumbers, repositoryId),
      );
    }

    if (isPy && !filter.isRuleDisabled(MASS_ASSIGNMENT_RULE_IDS.PYTHON_MASS_ASSIGNMENT)) {
      findings.push(
        ...inspectPythonMassAssignment(file.filename, text, addedLineNumbers, repositoryId),
      );
    }
  }

  return findings;
}
