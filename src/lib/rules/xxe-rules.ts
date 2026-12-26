/**
 * Deterministic XML External Entity (XXE) Prevention Rules (#3189)
 *
 * Flags XML parser configurations that resolve external entities or DTDs in
 * added code across Node.js/TypeScript, Python, and PHP (CWE-611):
 *
 * 1. `SEC_XXE_NODE_XML_ENTITY` (`CWE-611`):
 *    - `libxmljs` / `libxmljs2` with `noent: true`
 *    - `fast-xml-parser` (`XMLParser`) with `processEntities: true` (or without `processEntities: false` on request input)
 *    - `xml2js` / entity-expanding parsers configured with entity processing on user input
 *
 * 2. `SEC_XXE_PYTHON_XML_ENTITY` (`CWE-611`):
 *    - `lxml.etree.XMLParser` with `resolve_entities=True` or `load_dtd=True`
 *    - `xml.sax` / `xml.dom.minidom` parsing without `defusedxml`
 *
 * 3. `SEC_XXE_PHP_LIBXML_ENTITY` (`CWE-611`):
 *    - `libxml_disable_entity_loader(false)`
 *    - `LIBXML_NOENT` (or `LIBXML_DTDLOAD`) passed to PHP libxml / SimpleXML / DOMDocument
 *
 * Wired into `src/lib/rules/pattern-rules.ts` (`scanFileWithPatternRules`) and
 * `REGISTERED_RULE_RUNNERS`. Respects `disabledRules` in `.secureflow.json`.
 */

import { addedLines, parseUnifiedPatch } from "@/lib/armor/diff";
import { computeDynamicFingerprint, computeFingerprint } from "@/lib/armor/fingerprint";
import type { FileChange, ScanFinding } from "@/lib/armor/scanner";
import { detectFileLanguage } from "@/lib/scanner/language-detector";
import type { Severity } from "@/lib/severity";
import { createRuleDisableFilter } from "./disable-resolver";

export const XXE_RULE_IDS = {
  NODE_XXE: "SEC_XXE_NODE_XML_ENTITY",
  PYTHON_XXE: "SEC_XXE_PYTHON_XML_ENTITY",
  PHP_XXE: "SEC_XXE_PHP_LIBXML_ENTITY",
} as const;

export type XxeRuleId = (typeof XXE_RULE_IDS)[keyof typeof XXE_RULE_IDS];

export interface XxeFinding {
  ruleId: XxeRuleId;
  cwe: "CWE-611";
  severity: Severity;
  fileLocation: string;
  line: number;
  snippet: string;
  description: string;
  remediation: string;
}

export interface XxeRuleOptions {
  enabled?: boolean;
  disabledRules?: readonly string[];
  repositoryId?: string;
}

const JS_TS_FILE_RE = /\.(?:[cm]?[jt]sx?)$/i;
const PY_FILE_RE = /\.pyw?$/i;
const PHP_FILE_RE = /\.php\d?$/i;

const NODE_USER_INPUT_RE =
  /\b(?:req|request)\.(?:body|query|params)\b|\b(?:await\s+)?req\.text\s*\(|\buserXml\b|\buntrustedXml\b/;
const PY_USER_INPUT_RE =
  /\brequest\.(?:data|body|form|args|json)\b|\bxml_payload\b|\buntrusted_xml\b|\buser_xml\b/;

function lineNumberAt(text: string, offset: number): number {
  let line = 1;
  const limit = Math.min(offset, text.length);
  for (let i = 0; i < limit; i++) {
    if (text.charCodeAt(i) === 10) line++;
  }
  return line;
}

function isCommentLine(line: string): boolean {
  const t = line.trim();
  return !t || t.startsWith("//") || t.startsWith("/*") || t.startsWith("*") || t.startsWith("#");
}

function extractBalancedParenSpan(
  text: string,
  openParenSearchStart: number,
): {
  body: string;
  endIdx: number;
} {
  const openIdx = text.indexOf("(", openParenSearchStart);
  if (openIdx < 0 || openIdx - openParenSearchStart > 120) {
    return { body: "", endIdx: openParenSearchStart };
  }

  let depth = 0;
  let inSingle = false;
  let inDouble = false;
  let inTemplate = false;
  const maxEnd = Math.min(text.length, openIdx + 2500);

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

function buildXxeRemediation(stack: "node" | "python" | "php"): string {
  if (stack === "node") {
    return [
      "Disable DTD loading and external entity expansion (`noent: false`, `processEntities: false` in `fast-xml-parser`) before parsing untrusted XML:",
      "```ts",
      "// Safe libxmljs / fast-xml-parser configuration",
      "const doc = libxmljs.parseXml(xml, { noent: false, dtdload: false, nonet: true });",
      "const parser = new XMLParser({ processEntities: false });",
      "```",
    ].join("\n");
  }
  if (stack === "python") {
    return [
      "Use `defusedxml` for untrusted XML parsing, or disable entity resolution and DTD loading explicitly on `lxml.etree.XMLParser`:",
      "```python",
      "from defusedxml import ElementTree as SafeET",
      "# Or with lxml:",
      "safe_parser = etree.XMLParser(resolve_entities=False, no_network=True, load_dtd=False)",
      "root = SafeET.fromstring(xml_input)",
      "```",
    ].join("\n");
  }
  return [
    "Disable external entity loading (`libxml_disable_entity_loader(true)` on PHP < 8), omit `LIBXML_NOENT` and `LIBXML_DTDLOAD`, and pass `LIBXML_NONET`:",
    "```php",
    "libxml_disable_entity_loader(true);",
    "$dom = new DOMDocument();",
    "$dom->loadXML($xmlInput, LIBXML_NONET);",
    "```",
  ].join("\n");
}

function inspectNodeXxe(source: string, filename: string): XxeFinding[] {
  const findings: XxeFinding[] = [];
  const lines = source.split("\n");
  const hasNodeXmlLib =
    /\b(?:libxmljs2?|fast-xml-parser|xml2js)\b|\bXMLParser\b|\bnoent\b|\bprocessEntities\b/.test(
      source,
    );
  if (!hasNodeXmlLib) return findings;

  const hasUserInputInFile = NODE_USER_INPUT_RE.test(source);

  // 1. libxmljs / libxmljs2 with noent: true
  const libxmlCallRe = /\b(?:libxmljs\.)?(?:parseXml|parseXmlString|parseXmlAsync)\s*\(/g;
  let m: RegExpExecArray | null;
  while ((m = libxmlCallRe.exec(source)) !== null) {
    const startLine = lineNumberAt(source, m.index);
    if (isCommentLine(lines[startLine - 1] ?? "")) continue;
    const span = extractBalancedParenSpan(source, m.index);
    if (/\bnoent\s*:\s*true\b/i.test(span.body) || /\bdtdload\s*:\s*true\b/i.test(span.body)) {
      findings.push({
        ruleId: XXE_RULE_IDS.NODE_XXE,
        cwe: "CWE-611",
        severity: "HIGH",
        fileLocation: filename,
        line: startLine,
        snippet: (lines[startLine - 1] ?? m[0]).trim(),
        description: `libxmljs XML parser enables external entity substitution (\`noent: true\` / \`dtdload: true\`) in \`${filename}\`, exposing XXE.`,
        remediation: buildXxeRemediation("node"),
      });
    }
  }

  // 2. fast-xml-parser XMLParser({ processEntities: true }) or xml2js entity resolution on user input
  const fastXmlRe = /\bnew\s+XMLParser\s*\(/g;
  while ((m = fastXmlRe.exec(source)) !== null) {
    const startLine = lineNumberAt(source, m.index);
    if (isCommentLine(lines[startLine - 1] ?? "")) continue;
    const span = extractBalancedParenSpan(source, m.index);
    const hasExplicitFalse = /\bprocessEntities\s*:\s*false\b/i.test(span.body);
    const hasExplicitTrue = /\bprocessEntities\s*:\s*true\b/i.test(span.body);
    if (hasExplicitTrue || (!hasExplicitFalse && hasUserInputInFile)) {
      findings.push({
        ruleId: XXE_RULE_IDS.NODE_XXE,
        cwe: "CWE-611",
        severity: "HIGH",
        fileLocation: filename,
        line: startLine,
        snippet: (lines[startLine - 1] ?? m[0]).trim(),
        description: `\`fast-xml-parser\` \`XMLParser\` allows entity expansion without \`processEntities: false\` in \`${filename}\`.`,
        remediation: buildXxeRemediation("node"),
      });
    }
  }

  // 3. xml2js with entity expansion / custom entities enabled on user input
  if (/\bxml2js\b/.test(source)) {
    const xml2jsRe = /\b(?:new\s+xml2js\.Parser|xml2js\.parseString(?:Promise)?|parseString)\s*\(/g;
    while ((m = xml2jsRe.exec(source)) !== null) {
      const startLine = lineNumberAt(source, m.index);
      if (isCommentLine(lines[startLine - 1] ?? "")) continue;
      const span = extractBalancedParenSpan(source, m.index);
      if (
        /\b(?:processEntities|resolveEntities|strictEntities)\s*:\s*true\b/i.test(span.body) ||
        (/\bnoent\s*:\s*true\b/i.test(source) && hasUserInputInFile)
      ) {
        findings.push({
          ruleId: XXE_RULE_IDS.NODE_XXE,
          cwe: "CWE-611",
          severity: "HIGH",
          fileLocation: filename,
          line: startLine,
          snippet: (lines[startLine - 1] ?? m[0]).trim(),
          description: `\`xml2js\` parser configuration enables entity processing in \`${filename}\`.`,
          remediation: buildXxeRemediation("node"),
        });
      }
    }
  }

  return findings;
}

function inspectPythonXxe(source: string, filename: string): XxeFinding[] {
  const findings: XxeFinding[] = [];
  const lines = source.split("\n");
  const usesDefusedXml = /\bdefusedxml\b/.test(source);
  const hasUserInput = PY_USER_INPUT_RE.test(source);

  // 1. lxml.etree.XMLParser(resolve_entities=True) or load_dtd=True
  if (/\blxml\b|\bXMLParser\b/.test(source)) {
    const lxmlParserRe = /\b(?:etree\.)?XMLParser\s*\(/g;
    let m: RegExpExecArray | null;
    while ((m = lxmlParserRe.exec(source)) !== null) {
      const startLine = lineNumberAt(source, m.index);
      if (isCommentLine(lines[startLine - 1] ?? "")) continue;
      const span = extractBalancedParenSpan(source, m.index);
      const hasUnsafeResolve = /\bresolve_entities\s*=\s*True\b/i.test(span.body);
      const hasUnsafeDtd = /\bload_dtd\s*=\s*True\b/i.test(span.body);
      if (hasUnsafeResolve || hasUnsafeDtd) {
        findings.push({
          ruleId: XXE_RULE_IDS.PYTHON_XXE,
          cwe: "CWE-611",
          severity: "HIGH",
          fileLocation: filename,
          line: startLine,
          snippet: (lines[startLine - 1] ?? m[0]).trim(),
          description: `\`lxml.etree.XMLParser\` enables external entity resolution or DTD loading (\`resolve_entities=True\` / \`load_dtd=True\`) in \`${filename}\`.`,
          remediation: buildXxeRemediation("python"),
        });
      }
    }
  }

  // 2. xml.sax / xml.dom.minidom on untrusted input without defusedxml
  if (!usesDefusedXml && /\bxml\.sax\b|\bxml\.dom\.minidom\b|\bminidom\b/.test(source)) {
    const unsafeStdlibXmlRe =
      /\b(?:xml\.sax\.(?:parse|parseString|make_parser)|minidom\.(?:parse|parseString))\s*\(/g;
    let m: RegExpExecArray | null;
    while ((m = unsafeStdlibXmlRe.exec(source)) !== null) {
      const startLine = lineNumberAt(source, m.index);
      if (isCommentLine(lines[startLine - 1] ?? "")) continue;
      const span = extractBalancedParenSpan(source, m.index);
      if (
        hasUserInput ||
        PY_USER_INPUT_RE.test(span.body) ||
        /\bxml\.sax\b|\bxml\.dom\.minidom\b/.test(source)
      ) {
        findings.push({
          ruleId: XXE_RULE_IDS.PYTHON_XXE,
          cwe: "CWE-611",
          severity: "HIGH",
          fileLocation: filename,
          line: startLine,
          snippet: (lines[startLine - 1] ?? m[0]).trim(),
          description: `Python stdlib XML parser (\`${m[0].slice(0, -1)}\`) used without \`defusedxml\` in \`${filename}\`, risking XML external entity or entity-expansion attacks.`,
          remediation: buildXxeRemediation("python"),
        });
      }
    }
  }

  return findings;
}

function inspectPhpXxe(source: string, filename: string): XxeFinding[] {
  const findings: XxeFinding[] = [];
  const lines = source.split("\n");

  const loaderFalseRe = /\blibxml_disable_entity_loader\s*\(\s*false\s*\)/gi;
  let m: RegExpExecArray | null;
  while ((m = loaderFalseRe.exec(source)) !== null) {
    const line = lineNumberAt(source, m.index);
    if (isCommentLine(lines[line - 1] ?? "")) continue;
    findings.push({
      ruleId: XXE_RULE_IDS.PHP_XXE,
      cwe: "CWE-611",
      severity: "HIGH",
      fileLocation: filename,
      line,
      snippet: (lines[line - 1] ?? m[0]).trim(),
      description: `\`libxml_disable_entity_loader(false)\` explicitly enables external entity loading in \`${filename}\`.`,
      remediation: buildXxeRemediation("php"),
    });
  }

  const libxmlNoentRe = /\b(?:LIBXML_NOENT|LIBXML_DTDLOAD)\b/g;
  while ((m = libxmlNoentRe.exec(source)) !== null) {
    const line = lineNumberAt(source, m.index);
    if (isCommentLine(lines[line - 1] ?? "")) continue;
    findings.push({
      ruleId: XXE_RULE_IDS.PHP_XXE,
      cwe: "CWE-611",
      severity: "HIGH",
      fileLocation: filename,
      line,
      snippet: (lines[line - 1] ?? m[0]).trim(),
      description: `PHP XML parser flag \`${m[0]}\` enables DTD/external entity substitution in \`${filename}\`.`,
      remediation: buildXxeRemediation("php"),
    });
  }

  return findings;
}

/**
 * Evaluates raw decoded source and returns structured `XxeFinding[]` entries (#3189).
 */
export function scanSourceForXxe(source: string, filename: string): XxeFinding[] {
  if (!source || !source.trim()) return [];
  if (JS_TS_FILE_RE.test(filename)) {
    return inspectNodeXxe(source, filename);
  }
  if (PY_FILE_RE.test(filename)) {
    return inspectPythonXxe(source, filename);
  }
  if (PHP_FILE_RE.test(filename)) {
    return inspectPhpXxe(source, filename);
  }
  return [];
}

function reconstructAddedText(file: FileChange): {
  source: string;
  addedLineNumbers: Set<number> | null;
} {
  if (file.patch && file.patch.trim()) {
    const patch = file.patch.replace(/\r\n/g, "\n");
    if (patch.includes("@@")) {
      const parsed = parseUnifiedPatch(patch);
      const added = addedLines(parsed);
      const byLine = new Map<number, string>();
      let maxLine = 0;
      for (const l of parsed.lines) {
        byLine.set(l.number, l.content);
        if (l.number > maxLine) maxLine = l.number;
      }
      const all: string[] = [];
      for (let n = 1; n <= maxLine; n++) {
        all.push(byLine.get(n) ?? "");
      }
      return {
        source: all.join("\n"),
        addedLineNumbers: new Set(added.map((a) => a.number)),
      };
    }

    const rawLines = patch.split("\n");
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
      return { source: kept.join("\n"), addedLineNumbers: added };
    }
  }

  return {
    source: (file.content ?? file.patch ?? "").replace(/\r\n/g, "\n"),
    addedLineNumbers: null,
  };
}

/**
 * Pattern-rules pipeline hook invoked from `src/lib/rules/pattern-rules.ts` (#3189).
 */
export function scanChangedFileForXxe(
  file: FileChange,
  repositoryId = "default-repo",
  options: { enabled?: boolean; disabledRules?: readonly string[] } = {},
): ScanFinding[] {
  const filter = createRuleDisableFilter(
    {
      enabled: options.enabled,
      disabledRules: options.disabledRules ? [...options.disabledRules] : undefined,
    },
    "patterns",
  );
  if (filter.familyDisabled) return [];

  const { source, addedLineNumbers } = reconstructAddedText(file);
  if (!source.trim()) return [];

  const rawFindings = scanSourceForXxe(source, file.filename)
    .filter((f) => !filter.isRuleDisabled(f.ruleId))
    .filter((f) => !addedLineNumbers || addedLineNumbers.has(f.line));

  const language = detectFileLanguage(file.filename).language;
  const seen = new Set<string>();
  const out: ScanFinding[] = [];

  for (const f of rawFindings) {
    const key = `${f.ruleId}:${f.line}`;
    if (seen.has(key)) continue;
    seen.add(key);

    const sigInput = `${f.ruleId}:${f.snippet}`;
    out.push({
      type: "XXE Injection",
      category: "injection",
      severity: f.severity,
      confidence: "HIGH",
      confidenceReason: `Deterministic CWE-611 XXE parser rule (${f.ruleId})`,
      fileLocation: f.fileLocation,
      lineStart: f.line,
      lineEnd: f.line,
      codeSnippet: f.snippet,
      description: `[${f.ruleId}] (${f.cwe}) ${f.description}\n\n${f.remediation}`,
      remediation: f.remediation,
      guidance: f.remediation,
      cwe: f.cwe,
      matchedSignatures: [f.ruleId, f.cwe],
      complianceTags: ["CWE-611", "XXE"],
      language,
      fingerprint: computeFingerprint(repositoryId, f.fileLocation, "XXE Injection", sigInput),
      dynamicFingerprint: computeDynamicFingerprint(
        repositoryId,
        f.fileLocation,
        "XXE Injection",
        sigInput,
      ).fingerprint,
    });
  }

  return out;
}

/**
 * Standalone runner evaluating changed files for CWE-611 XXE parser vulnerabilities (#3189).
 */
export function runXxeRules(
  files: readonly FileChange[],
  options: XxeRuleOptions = {},
): ScanFinding[] {
  const repositoryId = options.repositoryId || "default-repo";
  const out: ScanFinding[] = [];
  for (const file of files) {
    out.push(...scanChangedFileForXxe(file, repositoryId, options));
  }
  return out;
}
