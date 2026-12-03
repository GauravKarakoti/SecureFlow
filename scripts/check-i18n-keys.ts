import fs from "node:fs";
import path from "node:path";
import { validateLocaleCatalog } from "../src/lib/i18n/messages";

const messagesDir = path.resolve(process.cwd(), "messages");
const referencePath = path.join(messagesDir, "en.json");

if (!fs.existsSync(referencePath)) {
  console.error("❌ Reference translation catalog missing: messages/en.json");
  process.exit(1);
}

const reference = JSON.parse(fs.readFileSync(referencePath, "utf8")) as Record<string, unknown>;
const files = fs
  .readdirSync(messagesDir)
  .filter((file) => file.endsWith(".json") && file !== "en.json")
  .sort();

if (files.length === 0) {
  console.error("❌ No non-English translation catalogs found under messages/");
  process.exit(1);
}

let hasErrors = false;

for (const file of files) {
  const fullPath = path.join(messagesDir, file);
  const candidate = JSON.parse(fs.readFileSync(fullPath, "utf8")) as Record<string, unknown>;
  const { missingKeys, extraKeys, placeholderMismatches } = validateLocaleCatalog(
    reference,
    candidate,
  );

  if (missingKeys.length > 0) {
    hasErrors = true;
    console.error(`❌ ${file} is missing ${missingKeys.length} key(s) from en.json:`);
    for (const k of missingKeys) {
      console.error(`   - ${k}`);
    }
  }

  if (extraKeys.length > 0) {
    console.warn(`⚠️ ${file} has ${extraKeys.length} extra key(s) not in en.json:`);
    for (const k of extraKeys) {
      console.warn(`   - ${k}`);
    }
  }

  if (placeholderMismatches.length > 0) {
    hasErrors = true;
    console.error(`❌ ${file} has placeholder mismatches:`);
    for (const mismatch of placeholderMismatches) {
      console.error(
        `   - ${mismatch.key}: expected {${mismatch.expected.join(", ")}} got {${mismatch.actual.join(", ")}}`,
      );
    }
  }
}

if (hasErrors) {
  process.exit(1);
}

console.log(
  `✅ All ${files.length} translation catalog(s) match messages/en.json (${files.join(", ")}).`,
);
