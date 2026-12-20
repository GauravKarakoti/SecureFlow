import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { scanSqlForDestructiveOperations } from "../../scripts/check-migration-safety";

const ROOT = process.cwd();
const SCHEMA_PATH = path.join(ROOT, "prisma/schema.prisma");
const MIGRATION_PATH = path.join(ROOT, "prisma/migrations/20261220120000/migration.sql");

describe("Findings and AuditLog composite indexes (#2495)", () => {
  it("declares composite indexes for dashboard Findings and AuditLog filters in Prisma schema", () => {
    const schema = fs.readFileSync(SCHEMA_PATH, "utf8");

    const requiredSchemaIndexes = [
      // Finding
      "@@index([scanResultId, type, createdAt(sort: Desc)])",
      "@@index([type, severity, createdAt(sort: Desc)])",
      "@@index([tag, severity, createdAt(sort: Desc)])",
      "@@index([source, severity, createdAt(sort: Desc)])",
      "@@index([fileLocation, createdAt(sort: Desc)])",
      // AuditLog
      "@@index([timestamp(sort: Desc), id(sort: Desc)])",
      "@@index([decision, timestamp(sort: Desc)])",
      "@@index([actor, timestamp(sort: Desc)])",
      "@@index([userId, action, decision, timestamp(sort: Desc)])",
    ];

    for (const idx of requiredSchemaIndexes) {
      expect(schema, `Missing ${idx} in prisma/schema.prisma`).toContain(idx);
    }
  });

  it("provides an idempotent, non-destructive SQL migration matching all 9 composite indexes", () => {
    expect(fs.existsSync(MIGRATION_PATH)).toBe(true);
    const sql = fs.readFileSync(MIGRATION_PATH, "utf8");

    const expectedIndexNames = [
      "Finding_scanResultId_type_createdAt_idx",
      "Finding_type_severity_createdAt_idx",
      "Finding_tag_severity_createdAt_idx",
      "Finding_source_severity_createdAt_idx",
      "Finding_fileLocation_createdAt_idx",
      "AuditLog_timestamp_id_idx",
      "AuditLog_decision_timestamp_idx",
      "AuditLog_actor_timestamp_idx",
      "AuditLog_userId_action_decision_timestamp_idx",
    ];

    for (const indexName of expectedIndexNames) {
      expect(sql).toContain(`CREATE INDEX IF NOT EXISTS "${indexName}"`);
    }

    expect(scanSqlForDestructiveOperations(sql)).toEqual([]);
  });
});
