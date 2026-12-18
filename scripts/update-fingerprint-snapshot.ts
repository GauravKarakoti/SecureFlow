import fs from "node:fs";
import path from "node:path";
import {
  FINGERPRINT_SNAPSHOT_PATH,
  computeFixtureFingerprintSnapshot,
  diffFixtureFingerprintSnapshot,
  type FixtureFingerprintSnapshot,
} from "../src/lib/rules/fingerprint-fixtures";

function main(): void {
  const args = new Set(process.argv.slice(2));
  const noteFlagIndex = process.argv.indexOf("--note");
  const customNote =
    noteFlagIndex >= 0 && process.argv[noteFlagIndex + 1]
      ? process.argv[noteFlagIndex + 1].trim()
      : "";

  const snapshotExists = fs.existsSync(FINGERPRINT_SNAPSHOT_PATH);
  let previous: FixtureFingerprintSnapshot | null = null;
  if (snapshotExists) {
    previous = JSON.parse(
      fs.readFileSync(FINGERPRINT_SNAPSHOT_PATH, "utf8"),
    ) as FixtureFingerprintSnapshot;
  }

  const migrationNote =
    customNote || previous?.migrationNote || "Initial baseline fingerprint snapshot (#2917).";

  const next = computeFixtureFingerprintSnapshot(migrationNote);

  // Guard against silently regenerating hashes without bumping the version when
  // an existing snapshot already exists and hashes changed.
  if (previous && !args.has("--force")) {
    const sameVersions =
      previous.fingerprintVersion === next.fingerprintVersion &&
      previous.dynamicSignatureVersion === next.dynamicSignatureVersion;
    const diff = diffFixtureFingerprintSnapshot(previous, next);
    if (sameVersions && !diff.matches) {
      console.error(
        "Refusing to overwrite fixture-fingerprints.snapshot.json without a version bump.",
      );
      console.error(
        "Bump FINGERPRINT_ALGORITHM_VERSION in src/lib/armor/fingerprint.ts (or signature version) and document a migration note in docs/fingerprint-migrations.md first.",
      );
      console.error("Detected changes:\n - " + diff.reasons.join("\n - "));
      process.exit(1);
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
