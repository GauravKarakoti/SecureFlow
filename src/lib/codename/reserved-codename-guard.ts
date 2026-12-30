export type CodenameRejectionReason =
  | "INVALID_LENGTH"
  | "INVALID_CHARACTERS"
  | "RESERVED_HANDLE_BLOCKED"
  | "CODENAME_TAKEN";

export interface CodenameGuardResult {
  valid: boolean;
  canonical?: string;
  reason?: CodenameRejectionReason;
  suggestion?: string;
}

const CONFUSABLE_MAP: Record<string, string> = {
  "\u0430": "a", // Cyrillic a
  "\u0435": "e", // Cyrillic e
  "\u043E": "o", // Cyrillic o
  "\u0440": "p", // Cyrillic p
  "\u0441": "c", // Cyrillic c
  "\u0443": "y", // Cyrillic y
  "\u0445": "x", // Cyrillic x
  "\u0456": "i", // Cyrillic i
  "0": "o",
  "1": "i",
  "3": "e",
  "4": "a",
  "5": "s",
  "7": "t",
};

const RESERVED_SKELETONS = new Set([
  "secureflow",
  "admin",
  "administrator",
  "moderator",
  "support",
  "system",
  "root",
  "owner",
  "staff",
  "official",
  "professor",
  "theprofessor",
  "anonymous",
  "unknown",
  "deleted",
  "deleteduser",
  "null",
  "undefined",
  "none",
]);

export function normalizeConfusableCodename(raw: string): string {
  const nfkc = raw.normalize("NFKC").trim();
  let mapped = "";
  for (const ch of nfkc) {
    const lower = ch.toLowerCase();
    mapped += CONFUSABLE_MAP[lower] ?? lower;
  }
  return mapped.replace(/[^a-z0-9]/g, "");
}

export function suggestAvailableCodename(
  baseCanonical: string,
  existingKeys: ReadonlySet<string>,
): string {
  for (let suffix = 1; suffix <= 999; suffix++) {
    const candidate = `${baseCanonical}-${suffix}`;
    const key = candidate.toLowerCase().replace(/[^a-z0-9]/g, "");
    if (!existingKeys.has(key) && !RESERVED_SKELETONS.has(key)) {
      return candidate;
    }
  }
  return `${baseCanonical}-${Date.now().toString(36).slice(-4)}`;
}

export function evaluateCodenameWithHomoglyphGuard(
  raw: string,
  existingKeys: ReadonlySet<string> | readonly string[] = [],
): CodenameGuardResult {
  const trimmed = raw.normalize("NFKC").replace(/\s+/g, " ").trim();
  if (trimmed.length < 2 || trimmed.length > 30) {
    return { valid: false, reason: "INVALID_LENGTH" };
  }

  const skeleton = normalizeConfusableCodename(raw);
  if (RESERVED_SKELETONS.has(skeleton)) {
    return { valid: false, reason: "RESERVED_HANDLE_BLOCKED" };
  }

  if (!/^[a-zA-Z0-9 _-]+$/.test(trimmed)) {
    return { valid: false, reason: "INVALID_CHARACTERS" };
  }

  const existingSet =
    existingKeys instanceof Set
      ? existingKeys
      : new Set(
          Array.from(existingKeys, (k) => k.toLowerCase().replace(/[^a-z0-9]/g, "")),
        );

  const canonical = trimmed
    .split(" ")
    .map((w) => w.replace(/[a-zA-Z]+/g, (r) => r[0]!.toUpperCase() + r.slice(1).toLowerCase()))
    .join(" ");

  if (existingSet.has(canonical.toLowerCase().replace(/[^a-z0-9]/g, ""))) {
    return {
      valid: false,
      reason: "CODENAME_TAKEN",
      suggestion: suggestAvailableCodename(canonical, existingSet),
    };
  }

  return { valid: true, canonical };
}
