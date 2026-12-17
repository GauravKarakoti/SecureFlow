import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { generateSecureFlowJsonSchema } from "../packages/cli/src/contracts/index";

const SCHEMA_RELATIVE_PATH = path.join("public", "schema.json");

export interface ConfigSchemaCheckResult {
  ok: boolean;
  errors: string[];
  expectedText: string;
}

export function formatSchemaJson(schema: Record<string, unknown>): string {
  return JSON.stringify(schema, null, 2) + "\n";
}

export function checkConfigSchema(
  rootDir = process.cwd(),
  options: { write?: boolean } = {},
): ConfigSchemaCheckResult {
  const schemaPath = path.join(rootDir, SCHEMA_RELATIVE_PATH);
  const expectedText = formatSchemaJson(generateSecureFlowJsonSchema());
  const errors: string[] = [];

  if (options.write) {
    fs.mkdirSync(path.dirname(schemaPath), { recursive: true });
    fs.writeFileSync(schemaPath, expectedText, "utf8");
  }

  if (!fs.existsSync(schemaPath)) {
    errors.push(`Missing ${SCHEMA_RELATIVE_PATH}. Run: npm run schema:generate`);
    return { ok: false, errors, expectedText };
  }

  const currentText = fs.readFileSync(schemaPath, "utf8").replace(/\r\n/g, "\n");
  if (currentText !== expectedText.replace(/\r\n/g, "\n")) {
    errors.push(`${SCHEMA_RELATIVE_PATH} is out of date. Run: npm run schema:generate`);
  }

  return {
    ok: errors.length === 0,
    errors,
    expectedText,
  };
}

function main() {
  const writeMode = process.argv.includes("--write");
  const result = checkConfigSchema(process.cwd(), { write: writeMode });

  if (!result.ok) {
    for (const err of result.errors) {
      console.error(err);
    }
    process.exit(1);
  }

  if (writeMode) {
    console.log(`Updated ${SCHEMA_RELATIVE_PATH} from Zod config schema.`);
  } else {
    console.log(`${SCHEMA_RELATIVE_PATH} is in sync with Zod config schema.`);
  }
}

const isEntrypoint =
  process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isEntrypoint) {
  main();
}
