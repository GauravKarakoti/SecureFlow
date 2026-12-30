/**
 * Sandboxed Gate Expression Language (#3261)
 *
 * Implements a pure recursive-descent CEL-style boolean expression parser and
 * evaluator with zero `eval`, `new Function`, prototype traversal, I/O, or
 * unbounded execution:
 *
 *   Allowed variables: severity, rule, path, author, labels, branch
 *   Allowed operators: &&, ||, !, ==, !=, <, <=, >, >=, in
 *   Allowed methods:   .startsWith(s), .endsWith(s), .contains(s), .matchesGlob(g), .size()
 *   Allowed functions: size(x), contains(haystack, needle), severityAtLeast(level)
 *
 * Enforces strict length (512 chars), token count (128), AST depth (16), node
 * count (128), step count (500), and wall-clock time limits (10 ms default).
 */

import { isAtLeast, type Severity } from "@/lib/severity";

export const MAX_GATE_EXPRESSION_LENGTH = 512;
export const MAX_GATE_EXPRESSION_TOKENS = 128;
export const MAX_GATE_EXPRESSION_DEPTH = 16;
export const MAX_GATE_EXPRESSION_AST_NODES = 128;
export const MAX_GATE_EXPRESSION_EVAL_STEPS = 500;
export const DEFAULT_GATE_EXPRESSION_TIMEOUT_MS = 10;

export const ALLOWED_GATE_EXPRESSION_VARIABLES = [
  "severity",
  "rule",
  "path",
  "author",
  "labels",
  "branch",
] as const;

const ALLOWED_VAR_SET = new Set<string>(ALLOWED_GATE_EXPRESSION_VARIABLES);
const FORBIDDEN_IDENTIFIERS = new Set([
  "__proto__",
  "prototype",
  "constructor",
  "process",
  "global",
  "globalthis",
  "window",
  "require",
  "module",
  "exports",
  "import",
  "eval",
  "function",
  "fetch",
  "fs",
  "env",
]);

export interface GateExpressionLocation {
  /** 1-based line number in config or expression source. */
  line: number;
  /** 1-based column number in config or expression source. */
  column: number;
  /** 0-based character offset inside the expression string. */
  offset: number;
}

export interface GateExpressionParseError extends GateExpressionLocation {
  message: string;
}

export class GateExpressionTimeoutError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "GateExpressionTimeoutError";
  }
}

export type GateExpressionValue = string | number | boolean | readonly GateExpressionValue[];

export interface GateExpressionContext {
  severity: string;
  rule: string;
  path: string;
  author: string;
  labels: readonly string[];
  branch: string;
}

export type GateExpressionAst =
  | { kind: "literal"; value: string | number | boolean }
  | { kind: "array"; elements: GateExpressionAst[] }
  | { kind: "ident"; name: (typeof ALLOWED_GATE_EXPRESSION_VARIABLES)[number] }
  | { kind: "unary"; op: "!"; operand: GateExpressionAst }
  | {
      kind: "binary";
      op: "&&" | "||" | "==" | "!=" | "<" | "<=" | ">" | ">=" | "in";
      left: GateExpressionAst;
      right: GateExpressionAst;
    }
  | {
      kind: "method";
      target: GateExpressionAst;
      method: "startsWith" | "endsWith" | "contains" | "matchesGlob" | "size";
      args: GateExpressionAst[];
    }
  | {
      kind: "call";
      callee: "size" | "contains" | "severityAtLeast";
      args: GateExpressionAst[];
    };

export type ParseGateExpressionResult =
  | {
      ok: true;
      ast: GateExpressionAst;
      nodeCount: number;
      maxDepth: number;
    }
  | {
      ok: false;
      error: GateExpressionParseError;
    };

type TokenKind =
  | "ident"
  | "string"
  | "number"
  | "bool"
  | "op"
  | "lparen"
  | "rparen"
  | "lbracket"
  | "rbracket"
  | "dot"
  | "comma"
  | "eof";

interface Token {
  kind: TokenKind;
  value: string;
  line: number;
  column: number;
  offset: number;
}

function advancePosition(
  baseLine: number,
  baseColumn: number,
  text: string,
  uptoOffset: number,
): GateExpressionLocation {
  let line = baseLine;
  let column = baseColumn;
  for (let i = 0; i < uptoOffset; i++) {
    if (text.charCodeAt(i) === 10) {
      line += 1;
      column = 1;
    } else {
      column += 1;
    }
  }
  return { line, column, offset: uptoOffset };
}

function tokenizeExpression(
  source: string,
  baseLine: number,
  baseColumn: number,
): { ok: true; tokens: Token[] } | { ok: false; error: GateExpressionParseError } {
  const tokens: Token[] = [];
  let i = 0;

  const locAt = (offset: number) => advancePosition(baseLine, baseColumn, source, offset);

  while (i < source.length) {
    const ch = source[i]!;
    if (ch === " " || ch === "\t" || ch === "\r" || ch === "\n") {
      i += 1;
      continue;
    }

    if (tokens.length >= MAX_GATE_EXPRESSION_TOKENS) {
      return {
        ok: false,
        error: {
          ...locAt(i),
          message: `Expression exceeds maximum token limit of ${MAX_GATE_EXPRESSION_TOKENS}`,
        },
      };
    }

    const pos = locAt(i);
    const two = source.slice(i, i + 2);

    if (
      two === "&&" ||
      two === "||" ||
      two === "==" ||
      two === "!=" ||
      two === "<=" ||
      two === ">="
    ) {
      tokens.push({ kind: "op", value: two, ...pos });
      i += 2;
      continue;
    }

    if (ch === "!" || ch === "<" || ch === ">") {
      tokens.push({ kind: "op", value: ch, ...pos });
      i += 1;
      continue;
    }

    if (ch === "(") {
      tokens.push({ kind: "lparen", value: ch, ...pos });
      i += 1;
      continue;
    }
    if (ch === ")") {
      tokens.push({ kind: "rparen", value: ch, ...pos });
      i += 1;
      continue;
    }
    if (ch === "[") {
      tokens.push({ kind: "lbracket", value: ch, ...pos });
      i += 1;
      continue;
    }
    if (ch === "]") {
      tokens.push({ kind: "rbracket", value: ch, ...pos });
      i += 1;
      continue;
    }
    if (ch === ".") {
      tokens.push({ kind: "dot", value: ch, ...pos });
      i += 1;
      continue;
    }
    if (ch === ",") {
      tokens.push({ kind: "comma", value: ch, ...pos });
      i += 1;
      continue;
    }

    // String literal ('...' or "...")
    if (ch === "'" || ch === '"') {
      const quote = ch;
      let val = "";
      let j = i + 1;
      let closed = false;
      while (j < source.length) {
        const c = source[j]!;
        if (c === "\\") {
          const nextChar = source[j + 1];
          if (nextChar === undefined) break;
          val += nextChar === "n" ? "\n" : nextChar === "t" ? "\t" : nextChar;
          j += 2;
          continue;
        }
        if (c === quote) {
          closed = true;
          j += 1;
          break;
        }
        val += c;
        j += 1;
      }
      if (!closed) {
        return {
          ok: false,
          error: { ...pos, message: "Unterminated string literal in expression" },
        };
      }
      tokens.push({ kind: "string", value: val, ...pos });
      i = j;
      continue;
    }

    // Integer / float literal
    if (/[0-9]/.test(ch)) {
      let j = i + 1;
      while (j < source.length && /[0-9.]/.test(source[j]!)) j += 1;
      const rawNum = source.slice(i, j);
      if (!/^\d+(?:\.\d+)?$/.test(rawNum)) {
        return {
          ok: false,
          error: { ...pos, message: `Invalid numeric literal '${rawNum}'` },
        };
      }
      tokens.push({ kind: "number", value: rawNum, ...pos });
      i = j;
      continue;
    }

    // Identifier / keyword
    if (/[A-Za-z_]/.test(ch)) {
      let j = i + 1;
      while (j < source.length && /[A-Za-z0-9_]/.test(source[j]!)) j += 1;
      const word = source.slice(i, j);
      if (word === "true" || word === "false") {
        tokens.push({ kind: "bool", value: word, ...pos });
      } else if (word === "in") {
        tokens.push({ kind: "op", value: "in", ...pos });
      } else {
        tokens.push({ kind: "ident", value: word, ...pos });
      }
      i = j;
      continue;
    }

    return {
      ok: false,
      error: {
        ...pos,
        message: `Unsupported character or token '${ch}' in gate expression`,
      },
    };
  }

  tokens.push({ kind: "eof", value: "", ...locAt(source.length) });
  return { ok: true, tokens };
}

/**
 * Parses and validates a CEL-style gate expression inside strict length,
 * depth, token, and allowlist bounds. Never executes code during parsing.
 */
export function parseGateExpression(
  source: string,
  options: { baseLine?: number; baseColumn?: number } = {},
): ParseGateExpressionResult {
  const baseLine = options.baseLine ?? 1;
  const baseColumn = options.baseColumn ?? 1;

  if (typeof source !== "string" || !source.trim()) {
    return {
      ok: false,
      error: {
        line: baseLine,
        column: baseColumn,
        offset: 0,
        message: "Gate expression cannot be empty",
      },
    };
  }

  if (source.length > MAX_GATE_EXPRESSION_LENGTH) {
    return {
      ok: false,
      error: {
        line: baseLine,
        column: baseColumn,
        offset: 0,
        message: `Gate expression exceeds maximum length of ${MAX_GATE_EXPRESSION_LENGTH} characters`,
      },
    };
  }

  const lexed = tokenizeExpression(source, baseLine, baseColumn);
  if (!lexed.ok) return lexed;

  const tokens = lexed.tokens;
  let idx = 0;
  let nodeCount = 0;
  let maxDepth = 0;

  const peek = () => tokens[idx]!;
  const consume = () => tokens[idx++]!;

  const fail = (tok: Token, message: string): never => {
    const err = new Error(message) as Error & { parseError: GateExpressionParseError };
    err.parseError = {
      line: tok.line,
      column: tok.column,
      offset: tok.offset,
      message,
    };
    throw err;
  };

  const enterNode = (depth: number, tok: Token) => {
    if (depth > MAX_GATE_EXPRESSION_DEPTH) {
      fail(tok, `Expression exceeds maximum nesting depth of ${MAX_GATE_EXPRESSION_DEPTH}`);
    }
    if (depth > maxDepth) maxDepth = depth;
    nodeCount += 1;
    if (nodeCount > MAX_GATE_EXPRESSION_AST_NODES) {
      fail(tok, `Expression exceeds maximum AST node budget of ${MAX_GATE_EXPRESSION_AST_NODES}`);
    }
  };

  const parseOr = (depth: number): GateExpressionAst => {
    let left = parseAnd(depth);
    while (peek().kind === "op" && peek().value === "||") {
      const opTok = consume();
      enterNode(depth, opTok);
      const right = parseAnd(depth + 1);
      left = { kind: "binary", op: "||", left, right };
    }
    return left;
  };

  const parseAnd = (depth: number): GateExpressionAst => {
    let left = parseComparison(depth);
    while (peek().kind === "op" && peek().value === "&&") {
      const opTok = consume();
      enterNode(depth, opTok);
      const right = parseComparison(depth + 1);
      left = { kind: "binary", op: "&&", left, right };
    }
    return left;
  };

  const parseComparison = (depth: number): GateExpressionAst => {
    const left = parseUnary(depth);
    const tok = peek();
    if (
      tok.kind === "op" &&
      (tok.value === "==" ||
        tok.value === "!=" ||
        tok.value === "<" ||
        tok.value === "<=" ||
        tok.value === ">" ||
        tok.value === ">=" ||
        tok.value === "in")
    ) {
      const opTok = consume();
      enterNode(depth, opTok);
      const right = parseUnary(depth + 1);
      return {
        kind: "binary",
        op: opTok.value as "==" | "!=" | "<" | "<=" | ">" | ">=" | "in",
        left,
        right,
      };
    }
    return left;
  };

  const parseUnary = (depth: number): GateExpressionAst => {
    if (peek().kind === "op" && peek().value === "!") {
      const opTok = consume();
      enterNode(depth, opTok);
      const operand = parseUnary(depth + 1);
      return { kind: "unary", op: "!", operand };
    }
    return parsePostfix(depth);
  };

  const parsePostfix = (depth: number): GateExpressionAst => {
    let expr = parsePrimary(depth);
    while (peek().kind === "dot") {
      consume(); // '.'
      const memberTok = peek();
      if (memberTok.kind !== "ident") {
        fail(memberTok, "Expected whitelisted method name after '.'");
      }
      consume();
      if (FORBIDDEN_IDENTIFIERS.has(memberTok.value.toLowerCase())) {
        fail(memberTok, `Forbidden property access '${memberTok.value}'`);
      }
      if (
        memberTok.value !== "startsWith" &&
        memberTok.value !== "endsWith" &&
        memberTok.value !== "contains" &&
        memberTok.value !== "matchesGlob" &&
        memberTok.value !== "size"
      ) {
        fail(
          memberTok,
          `Unsupported method '${memberTok.value}'. Allowed: startsWith, endsWith, contains, matchesGlob, size`,
        );
      }
      if (peek().kind !== "lparen") {
        fail(peek(), `Method '${memberTok.value}' must be invoked with parentheses`);
      }
      consume(); // '('
      enterNode(depth, memberTok);
      const args: GateExpressionAst[] = [];
      if (peek().kind !== "rparen") {
        args.push(parseOr(depth + 1));
        while (peek().kind === "comma") {
          consume();
          args.push(parseOr(depth + 1));
        }
      }
      if (peek().kind !== "rparen") {
        fail(peek(), `Expected ')' closing method call '${memberTok.value}'`);
      }
      consume();
      if (memberTok.value === "size" && args.length !== 0) {
        fail(memberTok, "size() takes 0 arguments");
      }
      if (memberTok.value !== "size" && args.length !== 1) {
        fail(memberTok, `${memberTok.value}() requires exactly 1 argument`);
      }
      expr = {
        kind: "method",
        target: expr,
        method: memberTok.value as "startsWith" | "endsWith" | "contains" | "matchesGlob" | "size",
        args,
      };
    }
    return expr;
  };

  const parsePrimary = (depth: number): GateExpressionAst => {
    const tok = peek();
    if (tok.kind === "lparen") {
      consume();
      enterNode(depth, tok);
      const inner = parseOr(depth + 1);
      if (peek().kind !== "rparen") {
        fail(peek(), "Expected matching ')'");
      }
      consume();
      return inner;
    }

    if (tok.kind === "lbracket") {
      consume();
      enterNode(depth, tok);
      const elements: GateExpressionAst[] = [];
      if (peek().kind !== "rbracket") {
        elements.push(parseOr(depth + 1));
        while (peek().kind === "comma") {
          consume();
          elements.push(parseOr(depth + 1));
        }
      }
      if (peek().kind !== "rbracket") {
        fail(peek(), "Expected ']' closing list literal");
      }
      consume();
      return { kind: "array", elements };
    }

    if (tok.kind === "string") {
      consume();
      enterNode(depth, tok);
      return { kind: "literal", value: tok.value };
    }
    if (tok.kind === "number") {
      consume();
      enterNode(depth, tok);
      return { kind: "literal", value: Number(tok.value) };
    }
    if (tok.kind === "bool") {
      consume();
      enterNode(depth, tok);
      return { kind: "literal", value: tok.value === "true" };
    }

    if (tok.kind === "ident") {
      consume();
      const name = tok.value;
      if (FORBIDDEN_IDENTIFIERS.has(name.toLowerCase())) {
        fail(tok, `Forbidden identifier '${name}' in gate expression`);
      }

      if (peek().kind === "lparen") {
        if (name !== "size" && name !== "contains" && name !== "severityAtLeast") {
          fail(
            tok,
            `Unsupported function '${name}'. Allowed functions: size, contains, severityAtLeast`,
          );
        }
        consume(); // '('
        enterNode(depth, tok);
        const args: GateExpressionAst[] = [];
        if (peek().kind !== "rparen") {
          args.push(parseOr(depth + 1));
          while (peek().kind === "comma") {
            consume();
            args.push(parseOr(depth + 1));
          }
        }
        if (peek().kind !== "rparen") {
          fail(peek(), `Expected ')' closing function '${name}'`);
        }
        consume();
        const expectedArity = name === "contains" ? 2 : 1;
        if (args.length !== expectedArity) {
          fail(tok, `Function '${name}' expects ${expectedArity} argument(s)`);
        }
        return {
          kind: "call",
          callee: name as "contains" | "size" | "severityAtLeast",
          args,
        };
      }

      if (!ALLOWED_VAR_SET.has(name)) {
        fail(
          tok,
          `Unknown variable '${name}'. Allowed variables: ${ALLOWED_GATE_EXPRESSION_VARIABLES.join(", ")}`,
        );
      }
      enterNode(depth, tok);
      return { kind: "ident", name: name as (typeof ALLOWED_GATE_EXPRESSION_VARIABLES)[number] };
    }

    return fail(
      tok,
      tok.kind === "eof" ? "Unexpected end of expression" : `Unexpected token '${tok.value}'`,
    );
  };

  try {
    const ast = parseOr(1);
    if (peek().kind !== "eof") {
      fail(peek(), `Unexpected trailing token '${peek().value}'`);
    }
    return { ok: true, ast, nodeCount, maxDepth };
  } catch (err) {
    const parseErr = (err as { parseError?: GateExpressionParseError }).parseError;
    if (parseErr) {
      return { ok: false, error: parseErr };
    }
    return {
      ok: false,
      error: {
        line: baseLine,
        column: baseColumn,
        offset: 0,
        message: err instanceof Error ? err.message : "Invalid gate expression",
      },
    };
  }
}

/**
 * Linear-time glob matcher supporting `*`, `**`, and `?` without backtracking
 * vulnerabilities (rejects patterns longer than 200 chars).
 */
export function safeGlobMatch(value: string, pattern: string): boolean {
  if (pattern.length > 200) return false;
  const val = value.replace(/\\/g, "/");
  const pat = pattern.replace(/\\/g, "/");
  const valSegs = val.split("/");
  const patSegs = pat.split("/");

  const matchSegment = (s: string, p: string): boolean => {
    let si = 0;
    let pi = 0;
    let starIdx = -1;
    let matchIdx = 0;
    while (si < s.length) {
      if (pi < p.length && (p[pi] === "?" || p[pi] === s[si])) {
        si += 1;
        pi += 1;
      } else if (pi < p.length && p[pi] === "*") {
        starIdx = pi;
        matchIdx = si;
        pi += 1;
      } else if (starIdx !== -1) {
        pi = starIdx + 1;
        matchIdx += 1;
        si = matchIdx;
      } else {
        return false;
      }
    }
    while (pi < p.length && p[pi] === "*") pi += 1;
    return pi === p.length;
  };

  // Dynamic programming over segments prevents exponential `**` blowup
  const dp: boolean[][] = Array.from({ length: patSegs.length + 1 }, () =>
    Array(valSegs.length + 1).fill(false),
  );
  dp[0]![0] = true;
  for (let pi = 1; pi <= patSegs.length; pi++) {
    if (patSegs[pi - 1] === "**") {
      dp[pi]![0] = dp[pi - 1]![0]!;
    }
  }
  for (let pi = 1; pi <= patSegs.length; pi++) {
    const pSeg = patSegs[pi - 1]!;
    for (let si = 1; si <= valSegs.length; si++) {
      if (pSeg === "**") {
        dp[pi]![si] = dp[pi - 1]![si]! || dp[pi]![si - 1]!;
      } else if (dp[pi - 1]![si - 1] && matchSegment(valSegs[si - 1]!, pSeg)) {
        dp[pi]![si] = true;
      }
    }
  }

  return dp[patSegs.length]![valSegs.length]!;
}

export interface EvaluateGateExpressionOptions {
  timeoutMs?: number;
  maxSteps?: number;
  nowFn?: () => number;
}

/**
 * Evaluates a validated `GateExpressionAst` against sandboxed variables under
 * strict wall-clock and step budgets.
 */
export function evaluateGateExpressionAst(
  ast: GateExpressionAst,
  context: GateExpressionContext,
  options: EvaluateGateExpressionOptions = {},
): boolean {
  const timeoutMs = options.timeoutMs ?? DEFAULT_GATE_EXPRESSION_TIMEOUT_MS;
  const maxSteps = options.maxSteps ?? MAX_GATE_EXPRESSION_EVAL_STEPS;
  const now = options.nowFn ?? (() => Date.now());
  const startedAt = now();
  let steps = 0;

  const tick = () => {
    steps += 1;
    if (steps > maxSteps) {
      throw new GateExpressionTimeoutError(
        `Gate expression exceeded step limit of ${maxSteps} operations`,
      );
    }
    if (now() - startedAt > timeoutMs) {
      throw new GateExpressionTimeoutError(
        `Gate expression exceeded evaluation timeout of ${timeoutMs}ms`,
      );
    }
  };

  const evalNode = (node: GateExpressionAst): GateExpressionValue => {
    tick();

    switch (node.kind) {
      case "literal":
        return node.value;
      case "array":
        return node.elements.map((el) => evalNode(el));
      case "ident":
        switch (node.name) {
          case "severity":
            return context.severity;
          case "rule":
            return context.rule;
          case "path":
            return context.path;
          case "author":
            return context.author;
          case "labels":
            return context.labels;
          case "branch":
            return context.branch;
        }
      case "unary":
        return !Boolean(evalNode(node.operand));
      case "binary": {
        if (node.op === "&&") {
          return Boolean(evalNode(node.left)) && Boolean(evalNode(node.right));
        }
        if (node.op === "||") {
          return Boolean(evalNode(node.left)) || Boolean(evalNode(node.right));
        }
        const left = evalNode(node.left);
        const right = evalNode(node.right);
        switch (node.op) {
          case "==":
            return left === right;
          case "!=":
            return left !== right;
          case "<":
            return (
              typeof left === typeof right && (left as number | string) < (right as number | string)
            );
          case "<=":
            return (
              typeof left === typeof right &&
              (left as number | string) <= (right as number | string)
            );
          case ">":
            return (
              typeof left === typeof right && (left as number | string) > (right as number | string)
            );
          case ">=":
            return (
              typeof left === typeof right &&
              (left as number | string) >= (right as number | string)
            );
          case "in":
            return Array.isArray(right)
              ? right.some((item) => item === left)
              : typeof left === "string" && typeof right === "string"
                ? right.includes(left)
                : false;
        }
      }
      case "method": {
        const target = evalNode(node.target);
        if (node.method === "size") {
          return Array.isArray(target) || typeof target === "string" ? target.length : 0;
        }
        const arg = String(evalNode(node.args[0]!) ?? "");
        const targetStr = String(target ?? "");
        switch (node.method) {
          case "startsWith":
            return targetStr.startsWith(arg);
          case "endsWith":
            return targetStr.endsWith(arg);
          case "contains":
            return Array.isArray(target) ? target.includes(arg) : targetStr.includes(arg);
          case "matchesGlob":
            return safeGlobMatch(targetStr, arg);
        }
      }
      case "call": {
        const first = evalNode(node.args[0]!);
        if (node.callee === "size") {
          return Array.isArray(first) || typeof first === "string" ? first.length : 0;
        }
        if (node.callee === "severityAtLeast") {
          return isAtLeast(context.severity, String(first).toUpperCase() as Severity);
        }
        if (node.callee === "contains") {
          const needle = String(evalNode(node.args[1]!) ?? "");
          return Array.isArray(first)
            ? first.includes(needle)
            : String(first ?? "").includes(needle);
        }
        return false;
      }
    }
  };

  return Boolean(evalNode(ast));
}

export interface JsonStringOccurrence {
  value: string;
  line: number;
  column: number;
}

/**
 * Finds 1-based line and column locations (inside JSON string contents) of
 * `"expression"` / `"condition"` / `"when"` values in a `.secureflow.json` document
 * so expression parse errors report accurate file coordinates.
 */
export function locateExpressionStringsInJson(rawJson: string): JsonStringOccurrence[] {
  const results: JsonStringOccurrence[] = [];
  let line = 1;
  let col = 1;
  let i = 0;

  const advance = (ch: string) => {
    if (ch === "\n") {
      line += 1;
      col = 1;
    } else {
      col += 1;
    }
  };

  const readJsonString = (): {
    raw: string;
    decoded: string;
    contentLine: number;
    contentCol: number;
  } | null => {
    if (rawJson[i] !== '"') return null;
    i += 1;
    col += 1;
    const contentLine = line;
    const contentCol = col;
    let raw = "";
    let decoded = "";
    while (i < rawJson.length) {
      const ch = rawJson[i]!;
      if (ch === "\\") {
        const next = rawJson[i + 1];
        if (next === undefined) break;
        raw += ch + next;
        decoded += next === "n" ? "\n" : next === "t" ? "\t" : next;
        advance(ch);
        advance(next);
        i += 2;
        continue;
      }
      if (ch === '"') {
        advance(ch);
        i += 1;
        return { raw, decoded, contentLine, contentCol };
      }
      raw += ch;
      decoded += ch;
      advance(ch);
      i += 1;
    }
    return null;
  };

  while (i < rawJson.length) {
    const ch = rawJson[i]!;
    if (ch === "/" && rawJson[i + 1] === "/") {
      while (i < rawJson.length && rawJson[i] !== "\n") {
        advance(rawJson[i]!);
        i += 1;
      }
      continue;
    }
    if (ch === "/" && rawJson[i + 1] === "*") {
      advance(rawJson[i]!);
      advance(rawJson[i + 1]!);
      i += 2;
      while (i < rawJson.length && !(rawJson[i] === "*" && rawJson[i + 1] === "/")) {
        advance(rawJson[i]!);
        i += 1;
      }
      if (i + 1 < rawJson.length) {
        advance(rawJson[i]!);
        advance(rawJson[i + 1]!);
        i += 2;
      }
      continue;
    }
    if (ch === '"') {
      const keyStr = readJsonString();
      if (!keyStr) break;
      if (
        keyStr.decoded === "expression" ||
        keyStr.decoded === "condition" ||
        keyStr.decoded === "when" ||
        keyStr.decoded === "expr"
      ) {
        while (i < rawJson.length && /\s/.test(rawJson[i]!)) {
          advance(rawJson[i]!);
          i += 1;
        }
        if (rawJson[i] === ":") {
          advance(":");
          i += 1;
          while (i < rawJson.length && /\s/.test(rawJson[i]!)) {
            advance(rawJson[i]!);
            i += 1;
          }
          const valStr = readJsonString();
          if (valStr) {
            results.push({
              value: valStr.decoded,
              line: valStr.contentLine,
              column: valStr.contentCol,
            });
          }
        }
      }
      continue;
    }
    advance(ch);
    i += 1;
  }

  return results;
}
