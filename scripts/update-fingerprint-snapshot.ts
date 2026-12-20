import fs from "node:fs";
import path from "node:path";
import {
  FINGERPRINT_SNAPSHOT_PATH,
  computeFixtureFingerprintSnapshot,
  diffFixtureFingerprintSnapshot,
  type FixtureFingerprintSnapshot,
} from "../src/lib/rules/fingerprint-fixtures";

const FINGERPRINT_FILE_PATH = path.resolve(process.cwd(), "src/lib/armor/fingerprint.ts");

function bumpSemver(version: string, part: "patch" | "minor" | "major"): string {
  const match = version.trim().match(/^(\d+)\.(\d+)\.(\d+)(.*)$/);
  if (!match) {
    throw new Error(`Cannot auto-bump non-semver version: "${version}"`);
  }
  let major = Number(match[1]);
  let minor = Number(match[2]);
  let patch = Number(match[3]);

  if (part === "major") {
    major += 1;
    minor = 0;
    patch = 0;
  } else if (part === "minor") {
    minor += 1;
    patch = 0;
  } else {
    patch += 1;
  }

  return `${major}.${minor}.${patch}`;
}

function writeFingerprintAlgorithmVersion(nextVersion: string): void {
  const source = fs.readFileSync(FINGERPRINT_FILE_PATH, "utf8");
  const pattern = /(export const FINGERPRINT_ALGORITHM_VERSION\s*=\s*["'])([^"']+)(["'])/;
  if (!pattern.test(source)) {
    throw new Error(
      `Could not find FINGERPRINT_ALGORITHM_VERSION in ${path.relative(process.cwd(), FINGERPRINT_FILE_PATH)}`,
    );
  }
  const updated = source.replace(pattern, `$1${nextVersion}$3`);
  fs.writeFileSync(FINGERPRINT_FILE_PATH, updated, "utf8");
}

function appendMigrationNote(version: string, note: string, reasons: string[]): void {
  const migrationsPath = path.resolve(process.cwd(), "docs/fingerprint-migrations.md");
  if (!fs.existsSync(migrationsPath)) return;

  const date = new Date().toISOString().slice(0, 10);
  const summary = reasons.length > 0 ? reasons.join("; ") : "snapshot diff";
  const entry = `\n- **${version}** (${date}): ${note} — ${summary}\n`;
  fs.appendFileSync(migrationsPath, entry, "utf8");
}

function main(): void {
  const args = new Set(process.argv.slice(2));
  const noteFlagIndex = process.argv.indexOf("--note");
  const customNote =
    noteFlagIndex >= 0 && process.argv[noteFlagIndex + 1]
      ? process.argv[noteFlagIndex + 1].trim()
      : "";

  const bumpPart: "patch" | "minor" | "major" = args.has("--major")
    ? "major"
    : args.has("--minor")
      ? "minor"
      : "patch";
  const autoBump = !args.has("--no-bump") && !args.has("--strict");

  const snapshotExists = fs.existsSync(FINGERPRINT_SNAPSHOT_PATH);
  let previous: FixtureFingerprintSnapshot | null = null;
  if (snapshotExists) {
    previous = JSON.parse(
      fs.readFileSync(FINGERPRINT_SNAPSHOT_PATH, "utf8"),
    ) as FixtureFingerprintSnapshot;
  }

  const migrationNote =
    customNote || previous?.migrationNote || "Initial baseline fingerprint snapshot (#2917).";

  let next = computeFixtureFingerprintSnapshot(migrationNote);

  if (previous && !args.has("--force")) {
    const sameVersions =
      previous.fingerprintVersion === next.fingerprintVersion &&
      previous.dynamicSignatureVersion === next.dynamicSignatureVersion;
    const diff = diffFixtureFingerprintSnapshot(previous, next);

    if (sameVersions && !diff.matches) {
      if (!autoBump) {
        console.error(
          "Refusing to overwrite fixture-fingerprints.snapshot.json without a version bump.",
        );
        console.error(
          "Bump FINGERPRINT_ALGORITHM_VERSION in src/lib/armor/fingerprint.ts (or signature version) and document a migration note in docs/fingerprint-migrations.md first.",
        );
        console.error("Detected changes:\n - " + diff.reasons.join("\n - "));
        process.exit(1);
      }

      const bumpedVersion = bumpSemver(previous.fingerprintVersion, bumpPart);
      writeFingerprintAlgorithmVersion(bumpedVersion);
      appendMigrationNote(bumpedVersion, migrationNote, diff.reasons);

      // Recompute after updating the constant so any downstream consumers match.
      next = computeFixtureFingerprintSnapshot(migrationNote);
      if (next.fingerprintVersion !== bumpedVersion) {
        next = { ...next, fingerprintVersion: bumpedVersion };
      }
      console.log(
        `Auto-bumped FINGERPRINT_ALGORITHM_VERSION: ${previous.fingerprintVersion} -> ${bumpedVersion}`,
      );
    }
  }

  fs.mkdirSync(path.dirname(FINGERPRINT_SNAPSHOT_PATH), { recursive: true });
  fs.writeFileSync(FINGERPRINT_SNAPSHOT_PATH, `${JSON.stringify(next, null, 2)}\n`, "utf8");

  const fixtureCount = Object.keys(next.fixtures).length;
  console.log(
    `Wrote ${fixtureCount} rule fixture fingerprint entries to ${path.relative(process.cwd(), FINGERPRINT_SNAPSHOT_PATH)} (fingerprintVersion=${next.fingerprintVersion}, dynamicSignatureVersion=${next.dynamicSignatureVersion}).`,
  );
}

main();
