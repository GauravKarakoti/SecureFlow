import fs from "node:fs";
import path from "node:path";
import { policyPresetSchema } from "../src/lib/policies/presets-schema";

const DATA_DIR = path.resolve(process.cwd(), "src/lib/policies/presets/data");

export function validatePolicyPresetFiles(dataDir: string = DATA_DIR): {
  validCount: number;
  presetIds: string[];
} {
  if (!fs.existsSync(dataDir)) {
    throw new Error(`Policy preset data directory not found: ${dataDir}`);
  }

  const files = fs
    .readdirSync(dataDir)
    .filter((file) => file.endsWith(".json"))
    .sort();

  if (files.length === 0) {
    throw new Error(`No policy preset JSON files found in ${dataDir}`);
  }

  const seenIds = new Set<string>();
  const seenPolicyIds = new Set<string>();
  const presetIds: string[] = [];

  for (const file of files) {
    const filePath = path.join(dataDir, file);
    const raw = fs.readFileSync(filePath, "utf8");
    const parsedJson = JSON.parse(raw);
    const result = policyPresetSchema.safeParse(parsedJson);
    if (!result.success) {
      throw new Error(
        `Invalid policy preset data file '${file}': ${JSON.stringify(result.error.format())}`,
      );
    }

    const preset = result.data;
    if (seenIds.has(preset.id)) {
      throw new Error(`Duplicate preset id '${preset.id}' in '${file}'.`);
    }
    seenIds.add(preset.id);
    presetIds.push(preset.id);

    for (const policy of preset.policies) {
      if (seenPolicyIds.has(policy.id)) {
        throw new Error(`Duplicate policy id '${policy.id}' across preset data files.`);
      }
      seenPolicyIds.add(policy.id);

      // Verify any regexPatterns compile without SyntaxError
      for (const pattern of policy.rules.regexPatterns ?? []) {
        new RegExp(pattern, "m");
      }
    }
  }

  return { validCount: files.length, presetIds };
}

const isDirectRun =
  typeof process.argv[1] === "string" &&
  path.resolve(process.argv[1]).endsWith("validate-policy-presets.ts");

if (isDirectRun) {
  const summary = validatePolicyPresetFiles();
  console.log(
    `Validated ${summary.validCount} framework policy preset(s): ${summary.presetIds.join(", ")}`,
  );
}
