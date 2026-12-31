export type RepositoryTransitionKind =
  "REGISTERED" | "UNCHANGED" | "CASE_RENAMED" | "RENAMED" | "TRANSFERRED_ORG";

export interface RepositoryIdentityRecord {
  githubId: string;
  currentFullName: string;
  normalizedFullName: string;
  aliases: string[];
}

export interface ReconcileRepositoryIdentityInput {
  githubId: string | number | bigint;
  fullName: string;
  repositoryId?: string;
  userIds?: readonly string[];
}

export interface ReconcileRepositoryIdentityResult {
  transition: RepositoryTransitionKind;
  identity: RepositoryIdentityRecord;
  previousFullName?: string;
  reclaimedAliasFromGithubId?: string;
  invalidationKeys: string[];
}

export interface VelocitySeriesRecord {
  id?: string;
  findingId?: string;
  fingerprint?: string;
  severity?: string;
  createdAt?: string | Date;
  resolvedAt?: string | Date | null;
  resolvedDurationMs?: number;
}

export interface MergedRenamedVelocityResult<T extends VelocitySeriesRecord> {
  mergedRecords: T[];
  deduplicatedOverlapCount: number;
  medianResolveTimeMs: number | null;
  resolvedDurationsMs: number[];
}

export function normalizeGithubId(id: string | number | bigint): string {
  if (typeof id === "bigint") {
    return id.toString();
  }
  if (typeof id === "number") {
    if (!Number.isFinite(id)) {
      throw new Error(`Invalid numeric githubId: ${id}`);
    }
    return Math.trunc(id).toString();
  }
  const trimmed = String(id ?? "").trim();
  if (!trimmed) {
    throw new Error("githubId must not be empty");
  }
  return trimmed;
}

function splitOwnerAndRepo(fullName: string): { owner: string; repo: string; normalized: string } {
  const cleaned = fullName.trim().replace(/^\/+|\/+$/g, "");
  const [owner = "", repo = cleaned] = cleaned.split("/", 2);
  return {
    owner: owner.toLowerCase(),
    repo: repo.toLowerCase(),
    normalized: cleaned.toLowerCase(),
  };
}

/**
 * Enumerates every health-score and risk-velocity cache key affected by a
 * repository rename, org transfer, or finding state mutation.
 */
export function buildHealthCacheInvalidationKeys(input: {
  repositoryId?: string;
  githubId: string | number | bigint;
  previousFullName?: string;
  currentFullName: string;
  aliases?: readonly string[];
  userIds?: readonly string[];
}): string[] {
  const keys = new Set<string>();
  const ghId = normalizeGithubId(input.githubId);

  keys.add(`repo-health:gh:${ghId}`);
  keys.add(`repo-velocity:gh:${ghId}`);

  if (input.repositoryId?.trim()) {
    const rid = input.repositoryId.trim();
    keys.add(`repo-health:id:${rid}`);
    keys.add(`repo-velocity:id:${rid}`);
  }

  const candidateNames = [
    input.previousFullName,
    input.currentFullName,
    ...(input.aliases ?? []),
  ].filter((v): v is string => typeof v === "string" && v.trim().length > 0);

  for (const name of candidateNames) {
    const trimmed = name.trim();
    const lower = trimmed.toLowerCase();
    for (const variant of new Set([trimmed, lower])) {
      keys.add(`repo-health:slug:${variant}`);
      keys.add(`repo-velocity:slug:${variant}`);
    }
  }

  for (const uid of input.userIds ?? []) {
    const trimmedUser = uid.trim();
    if (trimmedUser) {
      keys.add(`repo-health:user:${trimmedUser}`);
    }
  }

  return Array.from(keys).sort((a, b) => a.localeCompare(b));
}

/**
 * Tracks canonical immutable `githubId` -> normalized `owner/repo` identities
 * across org transfers and renames, detaching stale aliases whenever an
 * abandoned slug is reused by a distinct `githubId`.
 */
export class RepositoryIdentityRegistry {
  private readonly byGithubId = new Map<
    string,
    { githubId: string; currentFullName: string; normalizedFullName: string; aliases: Set<string> }
  >();
  private readonly slugToGithubId = new Map<string, string>();

  registerOrReconcile(input: ReconcileRepositoryIdentityInput): ReconcileRepositoryIdentityResult {
    const githubId = normalizeGithubId(input.githubId);
    const trimmedName = input.fullName.trim();
    if (!trimmedName) {
      throw new Error("Repository fullName must not be empty");
    }

    const parsedNext = splitOwnerAndRepo(trimmedName);
    let reclaimedAliasFromGithubId: string | undefined;

    // Guard against abandoned-slug reuse by a brand-new numeric githubId:
    // detach the slug alias from the prior repository instead of colliding!
    const existingSlugOwner = this.slugToGithubId.get(parsedNext.normalized);
    if (existingSlugOwner && existingSlugOwner !== githubId) {
      reclaimedAliasFromGithubId = existingSlugOwner;
      const priorOwnerRecord = this.byGithubId.get(existingSlugOwner);
      priorOwnerRecord?.aliases.delete(parsedNext.normalized);
      this.slugToGithubId.delete(parsedNext.normalized);
    }

    const existing = this.byGithubId.get(githubId);
    if (!existing) {
      const record = {
        githubId,
        currentFullName: trimmedName,
        normalizedFullName: parsedNext.normalized,
        aliases: new Set<string>([parsedNext.normalized]),
      };
      this.byGithubId.set(githubId, record);
      this.slugToGithubId.set(parsedNext.normalized, githubId);
      const invalidationKeys = buildHealthCacheInvalidationKeys({
        repositoryId: input.repositoryId,
        githubId,
        currentFullName: trimmedName,
        userIds: input.userIds,
      });
      return {
        transition: "REGISTERED",
        identity: {
          githubId,
          currentFullName: record.currentFullName,
          normalizedFullName: record.normalizedFullName,
          aliases: Array.from(record.aliases),
        },
        reclaimedAliasFromGithubId,
        invalidationKeys,
      };
    }

    const previousFullName = existing.currentFullName;
    const parsedPrev = splitOwnerAndRepo(previousFullName);

    let transition: RepositoryTransitionKind = "UNCHANGED";
    if (parsedPrev.normalized === parsedNext.normalized) {
      transition = previousFullName !== trimmedName ? "CASE_RENAMED" : "UNCHANGED";
    } else if (parsedPrev.owner !== parsedNext.owner) {
      transition = "TRANSFERRED_ORG";
    } else {
      transition = "RENAMED";
    }

    existing.currentFullName = trimmedName;
    existing.normalizedFullName = parsedNext.normalized;
    existing.aliases.add(parsedNext.normalized);
    this.slugToGithubId.set(parsedNext.normalized, githubId);

    const invalidationKeys = buildHealthCacheInvalidationKeys({
      repositoryId: input.repositoryId,
      githubId,
      previousFullName,
      currentFullName: trimmedName,
      aliases: Array.from(existing.aliases),
      userIds: input.userIds,
    });

    return {
      transition,
      identity: {
        githubId,
        currentFullName: existing.currentFullName,
        normalizedFullName: existing.normalizedFullName,
        aliases: Array.from(existing.aliases),
      },
      previousFullName: transition === "UNCHANGED" ? undefined : previousFullName,
      reclaimedAliasFromGithubId,
      invalidationKeys,
    };
  }

  resolveByGithubId(githubId: string | number | bigint): RepositoryIdentityRecord | undefined {
    const id = normalizeGithubId(githubId);
    const rec = this.byGithubId.get(id);
    if (!rec) return undefined;
    return {
      githubId: rec.githubId,
      currentFullName: rec.currentFullName,
      normalizedFullName: rec.normalizedFullName,
      aliases: Array.from(rec.aliases),
    };
  }

  resolveByFullName(fullName: string): RepositoryIdentityRecord | undefined {
    const normalized = splitOwnerAndRepo(fullName).normalized;
    const ghId = this.slugToGithubId.get(normalized);
    if (!ghId) return undefined;
    return this.resolveByGithubId(ghId);
  }

  clear(): void {
    this.byGithubId.clear();
    this.slugToGithubId.clear();
  }
}

function resolveVelocityRecordKey(record: VelocitySeriesRecord): string {
  if (record.findingId?.trim()) return `fid:${record.findingId.trim()}`;
  if (record.id?.trim()) return `id:${record.id.trim()}`;
  if (record.fingerprint?.trim()) return `fp:${record.fingerprint.trim()}`;
  const created =
    record.createdAt instanceof Date
      ? record.createdAt.toISOString()
      : String(record.createdAt ?? "");
  const resolved =
    record.resolvedAt instanceof Date
      ? record.resolvedAt.toISOString()
      : String(record.resolvedAt ?? "");
  return `ts:${created}:${resolved}:${record.severity ?? ""}:${record.resolvedDurationMs ?? ""}`;
}

function extractDurationMs(record: VelocitySeriesRecord): number | null {
  if (
    typeof record.resolvedDurationMs === "number" &&
    Number.isFinite(record.resolvedDurationMs) &&
    record.resolvedDurationMs >= 0
  ) {
    return record.resolvedDurationMs;
  }
  if (record.createdAt && record.resolvedAt) {
    const startMs = new Date(record.createdAt).getTime();
    const endMs = new Date(record.resolvedAt).getTime();
    if (Number.isFinite(startMs) && Number.isFinite(endMs) && endMs >= startMs) {
      return endMs - startMs;
    }
  }
  return null;
}

/**
 * Merges pre-rename and post-rename MTTR resolution velocity records by stable
 * finding identity so repository transfers retain full historical accuracy
 * without double-counting overlapping snapshots.
 */
export function mergeRenamedVelocitySeries<T extends VelocitySeriesRecord>(
  previousSeries: readonly T[],
  currentSeries: readonly T[],
): MergedRenamedVelocityResult<T> {
  const byKey = new Map<string, T>();
  let deduplicatedOverlapCount = 0;

  for (const item of previousSeries) {
    const k = resolveVelocityRecordKey(item);
    byKey.set(k, item);
  }

  for (const item of currentSeries) {
    const k = resolveVelocityRecordKey(item);
    if (byKey.has(k)) {
      deduplicatedOverlapCount += 1;
    }
    byKey.set(k, item);
  }

  const mergedRecords = Array.from(byKey.values());
  const resolvedDurationsMs = mergedRecords
    .map(extractDurationMs)
    .filter((d): d is number => d !== null)
    .sort((a, b) => a - b);

  let medianResolveTimeMs: number | null = null;
  if (resolvedDurationsMs.length > 0) {
    const mid = Math.floor(resolvedDurationsMs.length / 2);
    medianResolveTimeMs =
      resolvedDurationsMs.length % 2 === 1
        ? resolvedDurationsMs[mid]!
        : Math.round((resolvedDurationsMs[mid - 1]! + resolvedDurationsMs[mid]!) / 2);
  }

  return {
    mergedRecords,
    deduplicatedOverlapCount,
    medianResolveTimeMs,
    resolvedDurationsMs,
  };
}
