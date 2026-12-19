import fs from "node:fs";
import path from "node:path";
import { checkEnvExampleMatchesSchema, generateEnvDocsMarkdown } from "../src/lib/env-docs";

const rootDir = process.cwd();
const envExamplePath = path.join(rootDir, ".env.example");
const docsPath = path.join(rootDir, "docs", "environment-variables.md");

const shouldWrite = process.argv.includes("--write");
const expectedDocs = generateEnvDocsMarkdown();

if (shouldWrite) {
  fs.writeFileSync(docsPath, expectedDocs, "utf8");
  console.log(`Updated ${path.relative(rootDir, docsPath)} from envSchema.`);
}

const envExample = fs.readFileSync(envExamplePath, "utf8");
const { missingInExample, unknownInExample } = checkEnvExampleMatchesSchema(envExample);

let hasFailure = false;

if (missingInExample.length > 0) {
  hasFailure = true;
  console.error(
    `Missing primary envSchema keys in .env.example:\n${missingInExample.map((k) => `  - ${k}`).join("\n")}`,
  );
}

if (unknownInExample.length > 0) {
  hasFailure = true;
  console.error(
    `Unknown keys in .env.example not defined in envSchema:\n${unknownInExample.map((k) => `  - ${k}`).join("\n")}`,
  );
}

if (!fs.existsSync(docsPath)) {
  hasFailure = true;
  console.error(
    `Missing generated docs file: ${path.relative(rootDir, docsPath)}. Run: npm run env:docs`,
  );
} else {
  const actualDocs = fs.readFileSync(docsPath, "utf8").replace(/\r\n/g, "\n");
  if (actualDocs !== expectedDocs.replace(/\r\n/g, "\n")) {
    hasFailure = true;
    console.error(
      `${path.relative(rootDir, docsPath)} is out of date with envSchema. Run: npm run env:docs`,
    );
  }
}

if (hasFailure) {
  process.exit(1);
}

console.log("✅ .env.example and docs/environment-variables.md match envSchema.");
