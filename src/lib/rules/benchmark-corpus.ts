import crypto from "node:crypto";
import type { FileChange } from "@/lib/armor/scanner";

export type BenchmarkCorpusSource = "synthetic" | "open-source";

export interface BenchmarkCorpusEntry {
  id: string;
  source: BenchmarkCorpusSource;
  description: string;
  file: FileChange;
  lineCount: number;
  byteSize: number;
}

export interface ScanBenchmarkCorpus {
  schemaVersion: "1.0.0";
  entries: readonly BenchmarkCorpusEntry[];
  totalFiles: number;
  totalLines: number;
  totalBytes: number;
  corpusDigest: string;
}

/** Deterministic PRNG (Mulberry32) so generated diffs are bit-for-bit identical across runs. */
function createSeededPrng(seed: number): () => number {
  let state = seed >>> 0;
  return () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = Math.imul(state ^ (state >>> 15), 1 | state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function toAddedDiffFile(filename: string, content: string): FileChange {
  const normalized = content.replace(/\r\n/g, "\n");
  const lines = normalized.split("\n");
  const patch = [`@@ -0,0 +1,${lines.length} @@`, ...lines.map((line) => `+${line}`)].join("\n");
  return {
    filename,
    patch,
    content: normalized,
  };
}

function buildEntry(
  id: string,
  source: BenchmarkCorpusSource,
  description: string,
  filename: string,
  content: string,
): BenchmarkCorpusEntry {
  const file = toAddedDiffFile(filename, content);
  return {
    id,
    source,
    description,
    file,
    lineCount: content.split("\n").length,
    byteSize:
      Buffer.byteLength(file.patch ?? "", "utf8") + Buffer.byteLength(file.content ?? "", "utf8"),
  };
}

function generateSyntheticTypeScriptApi(seed: number, routeCount: number): string {
  const rand = createSeededPrng(seed);
  const actions = ["list", "get", "create", "update", "archive", "export"];
  const lines: string[] = [
    'import type { NextRequest } from "next/server";',
    'import { z } from "zod";',
    'import { requireAuth } from "@/lib/auth";',
    "",
  ];

  for (let i = 0; i < routeCount; i += 1) {
    const action = actions[Math.floor(rand() * actions.length)];
    const resource = `resource_${i}_${Math.floor(rand() * 1000)}`;
    lines.push(
      `const schema_${i} = z.object({`,
      `  tenantId: z.string().min(1).max(64),`,
      `  page: z.number().int().min(1).max(500).default(1),`,
      `  filter: z.string().max(128).optional(),`,
      `});`,
      `export async function handle_${action}_${resource}(req: NextRequest) {`,
      `  const session = await requireAuth(req);`,
      `  const body = schema_${i}.parse(await req.json());`,
      `  const sql = "SELECT id, title, severity FROM findings WHERE tenant_id = $1 LIMIT $2";`,
      `  return { actor: session.userId, query: sql, params: [body.tenantId, body.page], action: "${action}" };`,
      `}`,
      "",
    );
  }
  return lines.join("\n");
}

function generateSyntheticPythonService(seed: number, handlerCount: number): string {
  const rand = createSeededPrng(seed);
  const modes = ["ingest", "normalize", "summarize", "validate"];
  const lines: string[] = [
    "import json",
    "import yaml",
    "from fastapi import APIRouter, Depends, HTTPException",
    "from pydantic import BaseModel, Field",
    "",
    "router = APIRouter(prefix='/api/v2/telemetry')",
    "",
  ];

  for (let i = 0; i < handlerCount; i += 1) {
    const mode = modes[Math.floor(rand() * modes.length)];
    const metric = `metric_${i}_${Math.floor(rand() * 999)}`;
    lines.push(
      `class Payload_${i}(BaseModel):`,
      `    workspace_id: str = Field(min_length=2, max_length=64)`,
      `    batch_size: int = Field(default=50, ge=1, le=500)`,
      `    label: str = "${mode}-${metric}"`,
      "",
      `@router.post("/${metric}")`,
      `async def process_${metric}(payload: Payload_${i}, current_user=Depends(get_current_user)):`,
      `    config = yaml.safe_load(json.dumps({"mode": "${mode}", "actor": str(current_user.id)}))`,
      `    if payload.batch_size > 500:`,
      `        raise HTTPException(status_code=400, detail="Batch limit exceeded")`,
      `    return {"status": "ok", "config": config, "workspace": payload.workspace_id}`,
      "",
    );
  }
  return lines.join("\n");
}

function generateSyntheticKubernetesManifest(seed: number, serviceCount: number): string {
  const rand = createSeededPrng(seed);
  const lines: string[] = ["# Synthetic multi-service Kubernetes deployment diff"];
  for (let i = 0; i < serviceCount; i += 1) {
    const replicas = 2 + Math.floor(rand() * 4);
    const port = 8080 + (i % 100);
    lines.push(
      "---",
      "apiVersion: apps/v1",
      "kind: Deployment",
      "metadata:",
      `  name: scanner-worker-${i}`,
      "  namespace: security-prod",
      "spec:",
      `  replicas: ${replicas}`,
      "  selector:",
      "    matchLabels:",
      `      app: scanner-worker-${i}`,
      "  template:",
      "    metadata:",
      "      labels:",
      `        app: scanner-worker-${i}`,
      "    spec:",
      "      securityContext:",
      "        runAsNonRoot: true",
      "      containers:",
      `        - name: worker-${i}`,
      `          image: ghcr.io/secureflow/worker@sha256:${"a".repeat(64)}`,
      "          ports:",
      `            - containerPort: ${port}`,
      "          env:",
      "            - name: PORT",
      `              value: "${port}"`,
    );
  }
  return lines.join("\n");
}

function generateSyntheticRegexStressDiff(seed: number, blockCount: number): string {
  const rand = createSeededPrng(seed);
  const lines: string[] = [
    "// Synthetic regex & backtracking stress fixture with long non-secret identifiers and URLs",
  ];
  for (let i = 0; i < blockCount; i += 1) {
    const seg = "alphaBetaGammaDelta0123456789".repeat(3);
    const url = `https://cdn.example.org/assets/v${i}/${"segment-path/".repeat(6)}bundle.${Math.floor(rand() * 9999)}.js`;
    lines.push(
      `export const FIXTURE_VECTOR_${i} = {`,
      `  traceLabel: "${seg}_${i}",`,
      `  documentationHref: "${url}",`,
      `  checksumHeader: "sha256-${"0123456789abcdef".repeat(4)}",`,
      `  sqlTemplate: "SELECT id, created_at FROM events WHERE kind = $1 AND partition = '${i}'",`,
      `};`,
    );
  }
  return lines.join("\n");
}

function buildOpenSourceExpressStyleDiff(): string {
  // Modeled on Express.js router/middleware patterns (multi-function module)
  const lines: string[] = [
    "/*! express-style router & content negotiation module */",
    'import { EventEmitter } from "node:events";',
    "",
  ];
  for (let i = 0; i < 65; i += 1) {
    lines.push(
      `export function matchLayerRoute_${i}(pathInput: string, baseUrl: string): { matched: boolean; path: string } {`,
      `  const normalized = pathInput.trim().replace(/\\/+/g, "/");`,
      `  if (!normalized.startsWith("/")) {`,
      `    return { matched: false, path: baseUrl };`,
      `  }`,
      `  const candidate = baseUrl === "/" ? normalized : baseUrl + normalized;`,
      `  return { matched: candidate.length > 0, path: candidate };`,
      `}`,
      "",
    );
  }
  return lines.join("\n");
}

function buildOpenSourceFastApiStyleDiff(): string {
  // Modeled on FastAPI dependency resolution & response serialization modules
  const lines: string[] = [
    "# FastAPI-style dependency validation and pagination helpers",
    "from dataclasses import dataclass",
    "from typing import Generic, List, Optional, TypeVar",
    "",
    'T = TypeVar("T")',
    "",
    "@dataclass(frozen=True)",
    "class PageWindow(Generic[T]):",
    "    items: List[T]",
    "    cursor: Optional[str] = None",
    "",
  ];
  for (let i = 0; i < 60; i += 1) {
    lines.push(
      `def validate_dependency_scope_${i}(scope_name: str, allowed: tuple[str, ...]) -> str:`,
      `    cleaned = scope_name.strip().lower()`,
      `    if cleaned not in allowed:`,
      `        raise ValueError(f"Unsupported scope: {cleaned}")`,
      `    return cleaned`,
      "",
    );
  }
  return lines.join("\n");
}

function buildOpenSourceWorkflowDiff(): string {
  const lines: string[] = [
    "name: Open-Source Style Multi-Matrix Release Verification",
    "on:",
    "  workflow_dispatch:",
    "permissions:",
    "  contents: read",
    "jobs:",
  ];
  for (let i = 0; i < 45; i += 1) {
    lines.push(
      `  verify_target_${i}:`,
      "    runs-on: ubuntu-24.04",
      "    steps:",
      "      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1",
      "        with:",
      "          persist-credentials: false",
      "      - name: Run Deterministic Verification",
      `        run: echo "Checking matrix target ${i}"`,
    );
  }
  return lines.join("\n");
}

function buildOpenSourceTerraformDiff(): string {
  const lines: string[] = ["# Open-source style VPC & observability module"];
  for (let i = 0; i < 55; i += 1) {
    lines.push(
      `resource "aws_cloudwatch_log_group" "service_logs_${i}" {`,
      `  name              = "/aws/secureflow/service-${i}"`,
      `  retention_in_days = 90`,
      `  tags = {`,
      `    Environment = "production"`,
      `    ManagedBy   = "terraform"`,
      `    Shard       = "shard-${i}"`,
      `  }`,
      `}`,
      "",
    );
  }
  return lines.join("\n");
}

/**
 * Computes a deterministic SHA-256 digest over the corpus files so CI compares runs
 * executed against the exact same dataset.
 */
export function computeBenchmarkCorpusDigest(entries: readonly BenchmarkCorpusEntry[]): string {
  const hash = crypto.createHash("sha256");
  for (const entry of [...entries].sort((a, b) => a.id.localeCompare(b.id))) {
    hash.update(`${entry.id}:${entry.source}:${entry.file.filename}\n`, "utf8");
    hash.update(entry.file.patch ?? "", "utf8");
    hash.update("\n---\n", "utf8");
  }
  return hash.digest("hex");
}

let cachedCorpus: ScanBenchmarkCorpus | null = null;

/**
 * Returns the deterministic benchmark corpus containing both large synthetic diffs
 * and open-source-derived multi-ecosystem diffs.
 */
export function getScanBenchmarkCorpus(): ScanBenchmarkCorpus {
  if (cachedCorpus) return cachedCorpus;

  const entries: BenchmarkCorpusEntry[] = [
    buildEntry(
      "synthetic-ts-monorepo-api",
      "synthetic",
      "Large synthetic TypeScript/Next.js API handlers & Zod validation schemas",
      "apps/api/src/generated/benchmark-routes.ts",
      generateSyntheticTypeScriptApi(326801, 140),
    ),
    buildEntry(
      "synthetic-python-etl-routers",
      "synthetic",
      "Large synthetic Python FastAPI ingestion endpoints with yaml.safe_load",
      "services/etl/benchmark_handlers.py",
      generateSyntheticPythonService(326802, 120),
    ),
    buildEntry(
      "synthetic-k8s-deployments",
      "synthetic",
      "Large synthetic hardened Kubernetes Deployment manifest bundle",
      "deploy/k8s/benchmark-workers.yaml",
      generateSyntheticKubernetesManifest(326803, 55),
    ),
    buildEntry(
      "synthetic-regex-stress",
      "synthetic",
      "Long non-secret identifiers, URLs, and SQL strings designed to expose backtracking regressions",
      "src/fixtures/benchmark-regex-stress.ts",
      generateSyntheticRegexStressDiff(326804, 150),
    ),
    buildEntry(
      "oss-express-router",
      "open-source",
      "Express.js-style layer matching & route normalization helpers",
      "packages/router/src/layer-match.ts",
      buildOpenSourceExpressStyleDiff(),
    ),
    buildEntry(
      "oss-fastapi-pagination",
      "open-source",
      "FastAPI-style dependency scope validation & pagination helpers",
      "services/gateway/dependencies.py",
      buildOpenSourceFastApiStyleDiff(),
    ),
    buildEntry(
      "oss-github-actions-matrix",
      "open-source",
      "Pinned SHA GitHub Actions multi-job release workflow",
      ".github/workflows/benchmark-release-matrix.yml",
      buildOpenSourceWorkflowDiff(),
    ),
    buildEntry(
      "oss-terraform-cloudwatch",
      "open-source",
      "Terraform AWS CloudWatch log group definitions",
      "infra/modules/logging/main.tf",
      buildOpenSourceTerraformDiff(),
    ),
  ];

  cachedCorpus = {
    schemaVersion: "1.0.0",
    entries,
    totalFiles: entries.length,
    totalLines: entries.reduce((sum, e) => sum + e.lineCount, 0),
    totalBytes: entries.reduce((sum, e) => sum + e.byteSize, 0),
    corpusDigest: computeBenchmarkCorpusDigest(entries),
  };

  return cachedCorpus;
}
