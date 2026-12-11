/**
 * OpenAPI Synchronization Verification Script (#1097, #1538, #2545)
 * Ensures openapi.yaml exists, conforms to spec, and matches implemented API
 * routes and HTTP methods under src/app/api in both directions (unless
 * explicitly allowlisted in .openapiignore).
 */

import fs from "fs";
import path from "path";
import { parse } from "yaml";

export const HTTP_METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"] as const;
export type HttpMethod = (typeof HTTP_METHODS)[number];

export interface RouteMethodDiff {
  path: string;
  method: HttpMethod;
}

export interface OpenApiParityResult {
  undocumentedRoutes: string[];
  removedSpecPaths: string[];
  undocumentedMethods: RouteMethodDiff[];
  removedSpecMethods: RouteMethodDiff[];
}

// Scan current and surrounding directories for openapi.yaml
export function findOpenApiYaml(fromDir: string = process.cwd()): string | null {
  let currentDir = path.resolve(fromDir);
  for (let i = 0; i < 3; i++) {
    const candidate = path.join(currentDir, "openapi.yaml");
    if (fs.existsSync(candidate)) return candidate;
    const parent = path.dirname(currentDir);
    if (parent === currentDir) break;
    currentDir = parent;
  }
  return null;
}

// Find optional .openapiignore file in the repository root or parent directories
export function findOpenApiIgnore(fromDir: string = process.cwd()): string | null {
  let currentDir = path.resolve(fromDir);
  for (let i = 0; i < 3; i++) {
    const candidate = path.join(currentDir, ".openapiignore");
    if (fs.existsSync(candidate)) return candidate;
    const parent = path.dirname(currentDir);
    if (parent === currentDir) break;
    currentDir = parent;
  }
  return null;
}

// Parse an ignore list string into pattern matchers (exact paths or wildcard prefixes)
export function parseIgnoreList(content: string): string[] {
  return content
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line.length > 0 && !line.startsWith("#"));
}

// Test if a route matches any pattern in the ignore list
export function isRouteIgnored(route: string, ignorePatterns: string[]): boolean {
  for (const pattern of ignorePatterns) {
    if (pattern === route) {
      return true;
    }
    if (pattern.endsWith("/*")) {
      const prefix = pattern.slice(0, -2);
      if (route === prefix || route.startsWith(prefix + "/")) {
        return true;
      }
    } else if (pattern.endsWith("*")) {
      const prefix = pattern.slice(0, -1);
      if (route.startsWith(prefix)) {
        return true;
      }
    }
  }
  return false;
}

function stripComments(source: string): string {
  return source.replace(/\/\*[\s\S]*?\*\//g, "").replace(/\/\/.*$/gm, "");
}

// Extract exported Next.js App Router HTTP handler methods from a route file.
export function extractRouteMethods(routeFileContent: string): HttpMethod[] {
  const cleaned = stripComments(routeFileContent);
  const methodSet = new Set<HttpMethod>();
  const valid = new Set<string>(HTTP_METHODS);

  for (const m of cleaned.matchAll(
    /export\s+(?:async\s+)?function\s+(GET|POST|PUT|PATCH|DELETE|OPTIONS|HEAD)\b/g,
  )) {
    methodSet.add(m[1] as HttpMethod);
  }
  for (const m of cleaned.matchAll(
    /export\s+(?:const|let|var)\s+(GET|POST|PUT|PATCH|DELETE|OPTIONS|HEAD)\b/g,
  )) {
    methodSet.add(m[1] as HttpMethod);
  }
  for (const m of cleaned.matchAll(/export\s*\{([^}]+)\}/g)) {
    for (const part of m[1].split(",")) {
      const alias = part
        .trim()
        .split(/\s+as\s+/)
        .pop()
        ?.trim();
      if (alias && valid.has(alias)) {
        methodSet.add(alias as HttpMethod);
      }
    }
  }

  return Array.from(methodSet).sort();
}

// Map every route handler under src/app/api to its OpenAPI path and HTTP methods.
// Route groups `(x)` drop out and `[id]` becomes `{id}`; catch-all segments (`[...nextauth]`) are skipped.
export function listApiRouteMethods(apiDir: string): Map<string, HttpMethod[]> {
  const routeMap = new Map<string, HttpMethod[]>();
  if (!fs.existsSync(apiDir)) return routeMap;

  const entries: Array<[string, HttpMethod[]]> = [];
  const walk = (dir: string, segments: string[]) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      if (entry.isDirectory()) {
        walk(path.join(dir, entry.name), [...segments, entry.name]);
      } else if (/^route\.(ts|tsx|js|jsx)$/.test(entry.name)) {
        if (segments.some((s) => s.startsWith("[..."))) continue;
        const parts = segments
          .filter((s) => !/^\(.*\)$/.test(s))
          .map((s) => s.replace(/^\[(.+)\]$/, "{$1}"));
        const routePath = ["/api", ...parts].join("/");
        const content = fs.readFileSync(path.join(dir, entry.name), "utf8");
        entries.push([routePath, extractRouteMethods(content)]);
      }
    }
  };
  walk(apiDir, []);

  entries.sort((a, b) => a[0].localeCompare(b[0]));
  for (const [routePath, methods] of entries) {
    routeMap.set(routePath, methods);
  }
  return routeMap;
}

// The OpenAPI path of every route handler under src/app/api: route groups `(x)` drop
// out and `[id]` becomes `{id}`. Catch-all segments (`[...nextauth]`) have no OpenAPI
// form, so those routes are skipped. A missing directory has no routes.
export function listApiRoutes(apiDir: string): string[] {
  return Array.from(listApiRouteMethods(apiDir).keys());
}

// Read each documented OpenAPI path and its HTTP methods from YAML.
export function documentedPathMethods(openApiContent: string): Map<string, HttpMethod[]> {
  const result = new Map<string, HttpMethod[]>();
  const valid = new Set<string>(HTTP_METHODS);

  try {
    const parsed = parse(openApiContent) as { paths?: Record<string, unknown> } | null;
    if (parsed && typeof parsed.paths === "object" && parsed.paths !== null) {
      for (const [pathKey, pathItem] of Object.entries(parsed.paths)) {
        if (!pathKey.startsWith("/")) continue;
        const methods: HttpMethod[] = [];
        if (pathItem && typeof pathItem === "object") {
          for (const key of Object.keys(pathItem)) {
            const upper = key.toUpperCase();
            if (valid.has(upper)) {
              methods.push(upper as HttpMethod);
            }
          }
        }
        result.set(pathKey, methods.sort());
      }
      return result;
    }
  } catch {
    // Fall back to line-based extraction for partial snippets if YAML fails to parse.
  }

  for (const pathKey of documentedPaths(openApiContent)) {
    result.set(pathKey, []);
  }
  return result;
}

// The keys under `paths:` in the spec, read as the two-space-indented `/...:` lines.
export function documentedPaths(openApiContent: string): Set<string> {
  return new Set(Array.from(openApiContent.matchAll(/^ {2}(\/\S*):[ \t]*\r?$/gm), (m) => m[1]));
}

// Compare implemented API routes and methods with openapi.yaml in both directions.
export function compareApiSpecParity(params: {
  apiDir: string;
  openApiContent: string;
  ignorePatterns?: string[];
}): OpenApiParityResult {
  const ignorePatterns = params.ignorePatterns ?? [];
  const codeRoutes = listApiRouteMethods(params.apiDir);
  const specRoutes = documentedPathMethods(params.openApiContent);

  const undocumentedRoutes: string[] = [];
  const removedSpecPaths: string[] = [];
  const undocumentedMethods: RouteMethodDiff[] = [];
  const removedSpecMethods: RouteMethodDiff[] = [];

  for (const [routePath, codeMethods] of codeRoutes.entries()) {
    if (isRouteIgnored(routePath, ignorePatterns)) {
      continue;
    }
    const specMethods = specRoutes.get(routePath);
    if (!specMethods) {
      undocumentedRoutes.push(routePath);
      continue;
    }

    const specMethodSet = new Set(specMethods);
    const codeMethodSet = new Set(codeMethods);

    for (const method of codeMethods) {
      if (!specMethodSet.has(method)) {
        undocumentedMethods.push({ path: routePath, method });
      }
    }
    for (const method of specMethods) {
      if (!codeMethodSet.has(method)) {
        removedSpecMethods.push({ path: routePath, method });
      }
    }
  }

  for (const specPath of specRoutes.keys()) {
    if (!codeRoutes.has(specPath)) {
      removedSpecPaths.push(specPath);
    }
  }

  removedSpecPaths.sort();
  return {
    undocumentedRoutes,
    removedSpecPaths,
    undocumentedMethods,
    removedSpecMethods,
  };
}

export function verifyOpenApiSync(
  options: { cwd?: string; exitOnError?: boolean; ignoreFile?: string } = {},
): boolean {
  console.log("🔍 Verifying openapi.yaml synchronization...");

  const openApiFilePath = findOpenApiYaml(options.cwd);

  if (!openApiFilePath) {
    console.error("❌ Error: openapi.yaml could not be found in the workspace!");
    if (options.exitOnError !== false && process.env.NODE_ENV !== "test") {
      process.exit(1);
    }
    return false;
  }

  const openApiContent = fs.readFileSync(openApiFilePath, "utf8");
  if (!openApiContent.includes("openapi:") || !openApiContent.includes("paths:")) {
    console.error("❌ Error: openapi.yaml appears to be invalid or malformed!");
    if (options.exitOnError !== false && process.env.NODE_ENV !== "test") {
      process.exit(1);
    }
    return false;
  }

  const rootDir = path.dirname(openApiFilePath);
  const apiDir = path.join(rootDir, "src", "app", "api");

  // Load ignore patterns from options.ignoreFile or discovered .openapiignore
  let ignorePatterns: string[] = [];
  const ignoreFilePath = options.ignoreFile ?? findOpenApiIgnore(options.cwd ?? rootDir);
  if (ignoreFilePath && fs.existsSync(ignoreFilePath)) {
    ignorePatterns = parseIgnoreList(fs.readFileSync(ignoreFilePath, "utf8"));
  }

  const parity = compareApiSpecParity({
    apiDir,
    openApiContent,
    ignorePatterns,
  });

  const errorSections: string[] = [];

  if (parity.undocumentedRoutes.length > 0) {
    errorSections.push(
      `❌ Error: openapi.yaml does not document ${parity.undocumentedRoutes.length} API route(s):\n` +
        parity.undocumentedRoutes.map((route) => `   - ${route}`).join("\n") +
        `\n\nIf any of these are internal or private routes, add them to .openapiignore.`,
    );
  }

  if (parity.removedSpecPaths.length > 0) {
    errorSections.push(
      `❌ Error: openapi.yaml documents ${parity.removedSpecPaths.length} removed/missing API route(s):\n` +
        parity.removedSpecPaths.map((route) => `   - ${route}`).join("\n"),
    );
  }

  if (parity.undocumentedMethods.length > 0) {
    errorSections.push(
      `❌ Error: openapi.yaml is missing ${parity.undocumentedMethods.length} implemented HTTP method(s):\n` +
        parity.undocumentedMethods.map((m) => `   - ${m.method} ${m.path}`).join("\n"),
    );
  }

  if (parity.removedSpecMethods.length > 0) {
    errorSections.push(
      `❌ Error: openapi.yaml documents ${parity.removedSpecMethods.length} removed/missing HTTP method(s):\n` +
        parity.removedSpecMethods.map((m) => `   - ${m.method} ${m.path}`).join("\n"),
    );
  }

  if (errorSections.length > 0) {
    console.error(errorSections.join("\n\n"));
    if (options.exitOnError !== false && process.env.NODE_ENV !== "test") {
      process.exit(1);
    }
    return false;
  }

  console.log(`✅ OpenAPI specification verified at: ${openApiFilePath}`);
  console.log("✅ OpenAPI specification synchronization check passed successfully!");
  return true;
}

const isMain = process.argv[1] && /verify-openapi(\.ts|\.js)?$/.test(process.argv[1]);
if (isMain) {
  verifyOpenApiSync();
}
