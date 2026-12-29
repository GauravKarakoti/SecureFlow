#!/usr/bin/env tsx
/**
 * Synchronizes or verifies the locally mirrored OSV advisory dataset
 * (`src/data/advisories/osv-mirror.json`) used for offline dependency scanning (#3266).
 *
 * Usage:
 *   npm run advisories:sync -- --verify
 *   npm run advisories:sync -- --dry-run
 *   npm run advisories:sync -- --ecosystem=npm --packages=lodash,axios
 */

import fs from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";
import {
  computeAdvisoryMirrorDigest,
  DEFAULT_OFFLINE_MIRROR_PATH,
  OFFLINE_ADVISORY_SCHEMA_VERSION,
  verifyOfflineAdvisoryDataset,
  type OfflineAdvisoryMirrorDataset,
  type OfflineOsvAdvisory,
} from "../src/lib/sbom/offline-advisory-matcher";
import { extractSeverity, type OsvVulnerability } from "../src/lib/sbom/osv-client";

const OSV_QUERY_ENDPOINT = "https://api.osv.dev/v1/query";

export interface SyncOsvMirrorArgs {
  verify: boolean;
  dryRun: boolean;
  mirrorPath: string;
  ecosystem?: string;
  packages: string[];
  datasetVersion?: string;
  help: boolean;
}

export function parseSyncOsvArgs(
  argv: readonly string[],
  cwd: string = process.cwd(),
): SyncOsvMirrorArgs {
  const out: SyncOsvMirrorArgs = {
    verify: false,
    dryRun: false,
    mirrorPath: path.resolve(cwd, "src/data/advisories/osv-mirror.json"),
    packages: [],
    help: false,
  };

  for (const arg of argv) {
    if (arg === "--verify") out.verify = true;
    else if (arg === "--dry-run") out.dryRun = true;
    else if (arg === "--help" || arg === "-h") out.help = true;
    else if (arg.startsWith("--out=")) {
      out.mirrorPath = path.resolve(cwd, arg.slice("--out=".length));
    } else if (arg.startsWith("--ecosystem=")) {
      out.ecosystem = arg.slice("--ecosystem=".length).trim();
    } else if (arg.startsWith("--packages=")) {
      out.packages = arg
        .slice("--packages=".length)
        .split(",")
        .map((p) => p.trim())
        .filter(Boolean);
    } else if (arg.startsWith("--dataset-version=")) {
      out.datasetVersion = arg.slice("--dataset-version=".length).trim();
    }
  }

  return out;
}

export function mapRawOsvToOfflineAdvisory(
  ecosystem: string,
  packageName: string,
  vuln: OsvVulnerability,
): OfflineOsvAdvisory {
  const affectedEntry =
    (vuln.affected ?? []).find(
      (a) => a.package?.name?.toLowerCase() === packageName.toLowerCase(),
    ) ?? vuln.affected?.[0];

  return {
    id: vuln.id,
    ecosystem,
    packageName,
    ...(vuln.aliases && vuln.aliases.length > 0 ? { aliases: vuln.aliases } : {}),
    severity: extractSeverity(vuln),
    summary: vuln.summary ?? vuln.details?.slice(0, 180) ?? `Advisory ${vuln.id}`,
    ranges: (affectedEntry?.ranges ?? []).map((r) => ({
      type: r.type,
      events: r.events,
    })),
  };
}

export function mergeAdvisories(
  existing: readonly OfflineOsvAdvisory[],
  incoming: readonly OfflineOsvAdvisory[],
): OfflineOsvAdvisory[] {
  const merged = new Map<string, OfflineOsvAdvisory>();
  for (const item of existing) {
    merged.set(
      `${item.ecosystem.toLowerCase()}:${item.packageName.toLowerCase()}:${item.id}`,
      item,
    );
  }
  for (const item of incoming) {
    merged.set(
      `${item.ecosystem.toLowerCase()}:${item.packageName.toLowerCase()}:${item.id}`,
      item,
    );
  }
  return [...merged.values()].sort((a, b) =>
    `${a.ecosystem}:${a.packageName}:${a.id}`.localeCompare(
      `${b.ecosystem}:${b.packageName}:${b.id}`,
    ),
  );
}

export async function runOsvMirrorSync(
  argv: readonly string[] = process.argv.slice(2),
  fetchFn: typeof fetch = fetch,
): Promise<number> {
  const args = parseSyncOsvArgs(argv);

  if (args.help) {
    console.log(`SecureFlow Offline OSV Advisory Mirror Sync (#3266)

Usage:
  npm run advisories:sync -- [options]

Options:
  --verify                   Verify local mirror schema and SHA-256 checksum offline
  --dry-run                  Fetch/merge advisories without writing to disk
  --ecosystem=<name>         Ecosystem to query (npm, PyPI, Go, crates.io, RubyGems, Maven)
  --packages=<a,b,c>         Comma-separated package names to sync
  --dataset-version=<ver>    Explicit dataset version label
  --out=<path>               Custom mirror output path (default: src/data/advisories/osv-mirror.json)
`);
    return 0;
  }

  const mirrorPath = args.mirrorPath || DEFAULT_OFFLINE_MIRROR_PATH;
  const currentDataset: OfflineAdvisoryMirrorDataset = fs.existsSync(mirrorPath)
    ? (JSON.parse(fs.readFileSync(mirrorPath, "utf8")) as OfflineAdvisoryMirrorDataset)
    : {
        schemaVersion: OFFLINE_ADVISORY_SCHEMA_VERSION,
        datasetVersion: args.datasetVersion ?? new Date().toISOString().slice(0, 10),
        updatedAt: new Date().toISOString(),
        source: "osv.dev",
        sha256: "",
        advisories: [],
      };

  if (args.verify) {
    const check = verifyOfflineAdvisoryDataset(currentDataset);
    if (!check.valid) {
      console.error(`FAIL: ${check.error}`);
      return 1;
    }
    console.log(
      `PASS: Offline OSV mirror v${currentDataset.datasetVersion} verified (${currentDataset.advisories.length} advisories, sha256=${currentDataset.sha256.slice(0, 12)}...).`,
    );
    return 0;
  }

  const targets: Array<{ ecosystem: string; packageName: string }> = [];
  if (args.ecosystem && args.packages.length > 0) {
    for (const pkg of args.packages) {
      targets.push({ ecosystem: args.ecosystem, packageName: pkg });
    }
  } else {
    const seen = new Set<string>();
    for (const adv of currentDataset.advisories) {
      if (args.ecosystem && adv.ecosystem.toLowerCase() !== args.ecosystem.toLowerCase()) continue;
      const key = `${adv.ecosystem}:${adv.packageName}`;
      if (seen.has(key)) continue;
      seen.add(key);
      targets.push({ ecosystem: adv.ecosystem, packageName: adv.packageName });
    }
  }

  const fetchedAdvisories: OfflineOsvAdvisory[] = [];
  for (const target of targets) {
    const res = await fetchFn(OSV_QUERY_ENDPOINT, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        package: { ecosystem: target.ecosystem, name: target.packageName },
      }),
      signal: AbortSignal.timeout(15_000),
    });
    if (!res.ok) {
      throw new Error(
        `OSV query failed for ${target.ecosystem}/${target.packageName}: HTTP ${res.status}`,
      );
    }
    const payload = (await res.json()) as { vulns?: OsvVulnerability[] };
    for (const v of payload.vulns ?? []) {
      fetchedAdvisories.push(mapRawOsvToOfflineAdvisory(target.ecosystem, target.packageName, v));
    }
  }

  const merged = mergeAdvisories(currentDataset.advisories, fetchedAdvisories);
  const nextDataset: OfflineAdvisoryMirrorDataset = {
    schemaVersion: OFFLINE_ADVISORY_SCHEMA_VERSION,
    datasetVersion: args.datasetVersion ?? new Date().toISOString().slice(0, 10),
    updatedAt: new Date().toISOString(),
    source: "osv.dev",
    sha256: computeAdvisoryMirrorDigest(merged),
    advisories: merged,
  };

  if (!args.dryRun) {
    fs.mkdirSync(path.dirname(mirrorPath), { recursive: true });
    fs.writeFileSync(mirrorPath, JSON.stringify(nextDataset, null, 2) + "\n", "utf8");
  }

  console.log(
    `${args.dryRun ? "[DRY RUN] " : ""}Synced offline OSV mirror v${nextDataset.datasetVersion}: ${nextDataset.advisories.length} total advisories (${fetchedAdvisories.length} fetched), sha256=${nextDataset.sha256.slice(0, 12)}...`,
  );
  return 0;
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  runOsvMirrorSync().then(
    (code) => process.exit(code),
    (err) => {
      console.error(err instanceof Error ? err.message : String(err));
      process.exit(1);
    },
  );
}
