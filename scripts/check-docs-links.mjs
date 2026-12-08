import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const DEFAULT_REPO_ROOT = path.resolve(__dirname, "..");
export const DEFAULT_IGNORE_CONFIG_PATH = path.join(
  DEFAULT_REPO_ROOT,
  ".github",
  "link-check-ignore.json",
);

export function loadLinkCheckConfig(configPath = DEFAULT_IGNORE_CONFIG_PATH) {
  const raw = fs.readFileSync(configPath, "utf8");
  const parsed = JSON.parse(raw);
  const external = parsed.external ?? {};

  return {
    ignoreHosts: Array.isArray(parsed.ignoreHosts) ? parsed.ignoreHosts : [],
    ignorePatterns: Array.isArray(parsed.ignorePatterns) ? parsed.ignorePatterns : [],
    external: {
      timeoutMs: typeof external.timeoutMs === "number" ? external.timeoutMs : 8000,
      retries: typeof external.retries === "number" ? external.retries : 2,
      retryDelayMs: typeof external.retryDelayMs === "number" ? external.retryDelayMs : 500,
      failOnExternal: Boolean(external.failOnExternal),
      concurrency: typeof external.concurrency === "number" ? external.concurrency : 8,
    },
  };
}

export function collectMarkdownFiles(repoRoot = DEFAULT_REPO_ROOT) {
  const files = [];
  const readmePath = path.join(repoRoot, "README.md");
  if (fs.existsSync(readmePath)) {
    files.push(readmePath);
  }

  const docsDir = path.join(repoRoot, "docs");
  if (fs.existsSync(docsDir)) {
    const walk = (dir) => {
      for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
        if (entry.name === "node_modules" || entry.name === ".vitepress") continue;
        const fullPath = path.join(dir, entry.name);
        if (entry.isDirectory()) {
          walk(fullPath);
        } else if (entry.isFile() && entry.name.endsWith(".md")) {
          files.push(fullPath);
        }
      }
    };
    walk(docsDir);
  }

  return files.sort();
}

function stripFencedCodeBlocksPreservingLines(markdown) {
  const lines = markdown.split(/\r?\n/);
  let inFence = false;
  let fenceChar = "";
  let fenceLen = 0;

  return lines
    .map((line) => {
      const fenceMatch = line.match(/^\s*(`{3,}|~{3,})/);
      if (fenceMatch) {
        const marker = fenceMatch[1];
        if (!inFence) {
          inFence = true;
          fenceChar = marker[0];
          fenceLen = marker.length;
          return "";
        }
        if (marker[0] === fenceChar && marker.length >= fenceLen) {
          inFence = false;
          return "";
        }
      }
      return inFence ? "" : line;
    })
    .join("\n");
}

function stripMarkdownCodePreservingLines(markdown) {
  return stripFencedCodeBlocksPreservingLines(markdown)
    .split("\n")
    .map((line) => line.replace(/`[^`]*`/g, ""))
    .join("\n");
}

function toGitHubHeadingSlugs(rawHeading) {
  const withoutCustomId = rawHeading.replace(/\s*\{#[^}]+\}\s*$/, "");
  const plain = withoutCustomId
    .replace(/\[([^\]]+)\]\([^)]+\)/g, "$1")
    .replace(/<[^>]+>/g, "")
    .replace(/[`*_~]/g, "")
    .trim()
    .toLowerCase();

  // GitHub preserves word chars, spaces, hyphens, underscores, emojis, and variation selectors.
  const withEmoji = plain
    .replace(/[^\p{L}\p{N}\p{Extended_Pictographic}\uFE0F\u200D\s_-]/gu, "")
    .replace(/ /g, "-");
  const withMarksOnly = plain.replace(/[^\p{L}\p{N}\uFE0F\s_-]/gu, "").replace(/ /g, "-");
  const withoutEmoji = plain.replace(/[^\p{L}\p{N}\s_-]/gu, "").replace(/ /g, "-");
  const collapsed = plain
    .replace(/[^\p{L}\p{N}\s_-]/gu, "")
    .trim()
    .replace(/\s+/g, "-")
    .replace(/^-+|-+$/g, "");

  return Array.from(new Set([withEmoji, withMarksOnly, withoutEmoji, collapsed].filter(Boolean)));
}

export function extractHeadingAnchors(markdown) {
  const anchors = new Set();
  const counts = new Map();
  const stripped = stripFencedCodeBlocksPreservingLines(markdown);

  for (const line of stripped.split("\n")) {
    const headingMatch = line.match(/^\s{0,3}#{1,6}\s+(.+?)\s*#*\s*$/);
    if (headingMatch) {
      const customIdMatch = headingMatch[1].match(/\{#([A-Za-z0-9_.-]+)\}\s*$/);
      if (customIdMatch) {
        anchors.add(customIdMatch[1].toLowerCase());
      }

      const slugs = toGitHubHeadingSlugs(headingMatch[1]);
      if (slugs.length > 0) {
        const primary = slugs[0];
        const prev = counts.get(primary) ?? 0;
        counts.set(primary, prev + 1);
        for (const slug of slugs) {
          anchors.add(prev === 0 ? slug : `${slug}-${prev}`);
        }
      }
    }

    for (const htmlAnchor of line.matchAll(
      /<(?:a|div|span|h[1-6])[^>]*(?:id|name)=["']([^"']+)["']/gi,
    )) {
      anchors.add(htmlAnchor[1].trim().toLowerCase());
    }
  }

  return anchors;
}

function cleanTarget(raw) {
  let target = raw.trim();
  if (target.startsWith("<") && target.endsWith(">")) {
    target = target.slice(1, -1).trim();
  } else {
    // Strip optional markdown title: target "title" or target 'title'
    target = target.replace(/\s+(?:"[^"]*"|'[^']*')\s*$/, "").trim();
  }
  return target;
}

export function extractMarkdownLinks(markdown) {
  const stripped = stripMarkdownCodePreservingLines(markdown);
  const lines = stripped.split("\n");
  const links = [];

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const lineNum = i + 1;

    // Inline markdown links & images: [text](url) or ![alt](url)
    for (const match of line.matchAll(
      /!?\[[^\]]*\]\(([^()\r\n]*(?:\([^()\r\n]*\)[^()\r\n]*)*)\)/g,
    )) {
      const target = cleanTarget(match[1]);
      if (target) links.push({ target, line: lineNum });
    }

    // Reference link definitions: [id]: url
    const refMatch = line.match(/^\s*\[[^\]]+\]:\s*(\S+)/);
    if (refMatch) {
      const target = cleanTarget(refMatch[1]);
      if (target) links.push({ target, line: lineNum });
    }

    // HTML href/src links
    for (const htmlMatch of line.matchAll(/<(?:a|img)\b[^>]*?\b(?:href|src)=["']([^"']+)["']/gi)) {
      const target = cleanTarget(htmlMatch[1]);
      if (target) links.push({ target, line: lineNum });
    }
  }

  return links;
}

export function isIgnoredUrl(target, config) {
  for (const pattern of config.ignorePatterns) {
    if (new RegExp(pattern, "i").test(target)) return true;
  }

  if (/^https?:\/\//i.test(target)) {
    try {
      const host = new URL(target).hostname.toLowerCase();
      return config.ignoreHosts.some((ignored) => {
        const h = ignored.toLowerCase();
        return host === h || host.endsWith(`.${h}`);
      });
    } catch {
      return false;
    }
  }

  return false;
}

function resolveInternalFilePath(rawPathPart, sourceFile, repoRoot) {
  let decodedPath = rawPathPart;
  try {
    decodedPath = decodeURIComponent(rawPathPart);
  } catch {
    // Keep raw if malformed percent-encoding; existsSync will fail clearly.
  }

  const candidates = [];
  if (decodedPath.startsWith("/")) {
    const rel = decodedPath.replace(/^\/+/, "");
    candidates.push(
      path.join(repoRoot, rel),
      path.join(repoRoot, `${rel}.md`),
      path.join(repoRoot, rel, "index.md"),
      path.join(repoRoot, "docs", rel),
      path.join(repoRoot, "docs", `${rel}.md`),
      path.join(repoRoot, "docs", rel, "index.md"),
      path.join(repoRoot, "docs", "public", rel),
    );
  } else {
    const base = path.resolve(path.dirname(sourceFile), decodedPath);
    candidates.push(base, `${base}.md`, path.join(base, "index.md"), path.join(base, "README.md"));
  }

  for (const candidate of candidates) {
    if (fs.existsSync(candidate)) {
      return candidate;
    }
  }

  return null;
}

function sleep(ms) {
  return ms > 0 ? new Promise((resolve) => setTimeout(resolve, ms)) : Promise.resolve();
}

export async function checkSingleExternalUrl(url, options = {}) {
  const fetchImpl = options.fetchImpl ?? fetch;
  const timeoutMs = options.timeoutMs ?? 8000;
  const retries = options.retries ?? 2;
  const retryDelayMs = options.retryDelayMs ?? 500;

  let lastError = "";
  let lastStatus = null;

  for (let attempt = 0; attempt <= retries; attempt++) {
    for (const method of ["HEAD", "GET"]) {
      try {
        const res = await fetchImpl(url, {
          method,
          redirect: "follow",
          headers: { "user-agent": "SecureFlow-Docs-Link-Checker/1.0" },
          signal: AbortSignal.timeout(timeoutMs),
        });
        lastStatus = res.status;

        if (res.ok || (res.status >= 300 && res.status < 400)) {
          return { ok: true, status: res.status, attempts: attempt + 1 };
        }

        // Many hosts reject HEAD with 403/405/501; fall back to GET within same attempt.
        if (method === "HEAD" && (res.status === 405 || res.status === 403 || res.status === 501)) {
          continue;
        }

        lastError = `HTTP ${res.status}`;
        break;
      } catch (err) {
        lastError = err instanceof Error ? err.message : String(err);
        if (method === "HEAD") continue;
      }
    }

    const isRetryableStatus =
      lastStatus === null || lastStatus === 408 || lastStatus === 429 || lastStatus >= 500;
    if (!isRetryableStatus || attempt >= retries) {
      break;
    }

    await sleep(retryDelayMs * (attempt + 1));
  }

  return { ok: false, status: lastStatus, error: lastError || "Request failed" };
}

export async function checkDocsLinks(options = {}) {
  const repoRoot = options.repoRoot ?? DEFAULT_REPO_ROOT;
  const config = options.config ?? loadLinkCheckConfig(options.configPath);
  const files = options.files ?? collectMarkdownFiles(repoRoot);
  const checkExternal = options.checkExternal !== false;
  const fetchImpl = options.fetchImpl ?? fetch;

  const anchorCache = new Map();
  const getAnchors = (filePath) => {
    if (!anchorCache.has(filePath)) {
      const content = fs.readFileSync(filePath, "utf8");
      anchorCache.set(filePath, extractHeadingAnchors(content));
    }
    return anchorCache.get(filePath);
  };

  const internalErrors = [];
  const externalOccurrences = new Map();

  for (const file of files) {
    const relFile = path.relative(repoRoot, file);
    const content = fs.readFileSync(file, "utf8");
    const links = extractMarkdownLinks(content);

    for (const { target, line } of links) {
      if (isIgnoredUrl(target, config)) continue;

      if (/^https?:\/\//i.test(target)) {
        if (!externalOccurrences.has(target)) {
          externalOccurrences.set(target, []);
        }
        externalOccurrences.get(target).push({ file: relFile, line });
        continue;
      }

      if (/^[a-z][a-z0-9+.-]*:/i.test(target)) {
        // Non-http schemes (e.g. file://, data:) are not checked as doc paths.
        continue;
      }

      const hashIdx = target.indexOf("#");
      const rawPathPart = hashIdx === -1 ? target : target.slice(0, hashIdx);
      const rawAnchorPart = hashIdx === -1 ? "" : target.slice(hashIdx + 1);

      const resolvedFile = rawPathPart
        ? resolveInternalFilePath(rawPathPart, file, repoRoot)
        : file;

      if (!resolvedFile) {
        internalErrors.push({
          file: relFile,
          line,
          target,
          reason: `Target path not found: ${rawPathPart}`,
        });
        continue;
      }

      if (rawAnchorPart && !/^L\d+(-L\d+)?$/i.test(rawAnchorPart)) {
        let targetForAnchors = resolvedFile;
        if (fs.statSync(resolvedFile).isDirectory()) {
          const idxFile = path.join(resolvedFile, "index.md");
          const readmeFile = path.join(resolvedFile, "README.md");
          targetForAnchors = fs.existsSync(idxFile)
            ? idxFile
            : fs.existsSync(readmeFile)
              ? readmeFile
              : resolvedFile;
        }

        if (fs.statSync(targetForAnchors).isFile() && targetForAnchors.endsWith(".md")) {
          let anchorNormalized = rawAnchorPart.toLowerCase();
          try {
            anchorNormalized = decodeURIComponent(rawAnchorPart).toLowerCase();
          } catch {
            // ignore
          }
          const anchors = getAnchors(targetForAnchors);
          if (!anchors.has(anchorNormalized)) {
            internalErrors.push({
              file: relFile,
              line,
              target,
              reason: `Anchor "#${rawAnchorPart}" not found in ${path.relative(repoRoot, targetForAnchors)}`,
            });
          }
        }
      }
    }
  }

  const externalWarnings = [];
  if (checkExternal && externalOccurrences.size > 0) {
    const entries = Array.from(externalOccurrences.entries());
    const concurrency = Math.max(1, config.external.concurrency);
    let cursor = 0;

    const worker = async () => {
      while (cursor < entries.length) {
        const index = cursor++;
        const [url, refs] = entries[index];
        const res = await checkSingleExternalUrl(url, {
          fetchImpl,
          timeoutMs: config.external.timeoutMs,
          retries: config.external.retries,
          retryDelayMs: config.external.retryDelayMs,
        });
        if (!res.ok) {
          externalWarnings.push({
            url,
            refs,
            error: res.error,
          });
        }
      }
    };

    await Promise.all(
      Array.from({ length: Math.min(concurrency, entries.length) }, () => worker()),
    );
  }

  return {
    filesChecked: files.length,
    externalUrlsChecked: checkExternal ? externalOccurrences.size : 0,
    internalErrors,
    externalWarnings,
    failOnExternal: options.failOnExternal ?? config.external.failOnExternal,
  };
}

const isEntrypoint =
  process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

async function main() {
  const args = new Set(process.argv.slice(2));
  const internalOnly =
    args.has("--internal-only") || process.env.DOCS_LINKS_INTERNAL_ONLY === "true";
  const strictExternal = args.has("--strict-external");

  const result = await checkDocsLinks({
    checkExternal: !internalOnly,
    failOnExternal: strictExternal ? true : undefined,
  });

  console.log(
    `Checked ${result.filesChecked} markdown file(s) (${result.externalUrlsChecked} unique external URL(s)).`,
  );

  for (const err of result.internalErrors) {
    console.error(
      `::error file=${err.file},line=${err.line}::Broken internal link "${err.target}": ${err.reason}`,
    );
  }

  for (const warn of result.externalWarnings) {
    for (const ref of warn.refs) {
      const level = result.failOnExternal ? "::error" : "::warning";
      console.warn(
        `${level} file=${ref.file},line=${ref.line}::External link check failed for "${warn.url}": ${warn.error}`,
      );
    }
  }

  if (result.internalErrors.length > 0) {
    console.error(`❌ Found ${result.internalErrors.length} broken internal link(s).`);
    process.exit(1);
  }

  if (result.externalWarnings.length > 0 && result.failOnExternal) {
    console.error(
      `❌ Found ${result.externalWarnings.length} unreachable external link(s) in strict mode.`,
    );
    process.exit(1);
  }

  if (result.externalWarnings.length > 0) {
    console.warn(
      `⚠️ Reported ${result.externalWarnings.length} external link warning(s) (non-blocking).`,
    );
  } else {
    console.log("✅ All documentation links passed.");
  }
}

if (isEntrypoint) {
  main().catch((err) => {
    console.error(err);
    process.exit(1);
  });
}
