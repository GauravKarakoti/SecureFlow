import { describe, it, expect, afterEach } from "vitest";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const ROOT = path.resolve(__dirname, "..");
const BACKUP_SCRIPT = path.join(ROOT, "scripts/backup.sh");
const RESTORE_SCRIPT = path.join(ROOT, "scripts/restore.sh");
const DOC_PATH = path.join(ROOT, "docs/backup-restore.md");
const README_PATH = path.join(ROOT, "README.md");

const tempDirs: string[] = [];

function createMockEnv(opts: { tableCount?: number; failPgTool?: boolean } = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "sf-backup-test-"));
  tempDirs.push(dir);
  const binDir = path.join(dir, "bin");
  const outDir = path.join(dir, "backups");
  const logFile = path.join(dir, "invocations.log");
  fs.mkdirSync(binDir, { recursive: true });
  fs.mkdirSync(outDir, { recursive: true });

  const tableCount = opts.tableCount ?? 0;
  const shouldFail = opts.failPgTool ? "1" : "0";

  const makeExecutable = (name: string, body: string) => {
    const file = path.join(binDir, name);
    fs.writeFileSync(file, `#!/usr/bin/env bash\nset -euo pipefail\n${body}\n`, { mode: 0o755 });
  };

  makeExecutable(
    "pg_dump",
    `
echo "CMD:pg_dump ARGS:$*" >> "${logFile}"
echo "ENV:PGHOST=\${PGHOST:-}|PGPORT=\${PGPORT:-}|PGUSER=\${PGUSER:-}|PGPASSWORD=\${PGPASSWORD:-}|PGDATABASE=\${PGDATABASE:-}|PGSSLMODE=\${PGSSLMODE:-}|PGCHANNELBINDING=\${PGCHANNELBINDING:-}" >> "${logFile}"
if [ "${shouldFail}" = "1" ]; then
  echo "pg_dump: error connecting to postgresql://ops_admin:\${PGPASSWORD:-secret}@db.example.neon.tech:5432/secureflow_prod" >&2
  exit 2
fi
out=""
prev=""
for a in "$@"; do
  if [ "$prev" = "-f" ]; then out="$a"; fi
  prev="$a"
done
if [ -n "$out" ]; then
  printf 'PGDMP_MOCK_ARCHIVE' > "$out"
else
  printf 'PGDMP_MOCK_ARCHIVE'
fi
`,
  );

  makeExecutable(
    "pg_restore",
    `
echo "CMD:pg_restore ARGS:$*" >> "${logFile}"
echo "ENV:PGDATABASE=\${PGDATABASE:-}|PGPASSWORD=\${PGPASSWORD:-}" >> "${logFile}"
for a in "$@"; do
  if [ "$a" = "--list" ]; then
    echo "1; 1234 TABLE public Findings"
    exit 0
  fi
done
if [ "${shouldFail}" = "1" ]; then
  echo "pg_restore: error restoring postgresql://ops_admin:\${PGPASSWORD:-secret}@db.example.neon.tech:5432/secureflow_prod" >&2
  exit 2
fi
`,
  );

  makeExecutable(
    "psql",
    `
echo "CMD:psql ARGS:$*" >> "${logFile}"
echo "${tableCount}"
`,
  );

  makeExecutable(
    "docker",
    `
echo "CMD:docker ARGS:$*" >> "${logFile}"
if [[ "$*" == *"pg_dump"* ]]; then
  printf 'PGDMP_COMPOSE_ARCHIVE'
  exit 0
fi
if [[ "$*" == *"pg_restore --list"* ]]; then
  cat >/dev/null
  echo "1; 1234 TABLE public Findings"
  exit 0
fi
if [[ "$*" == *"psql"* ]]; then
  echo "${tableCount}"
  exit 0
fi
if [[ "$*" == *"pg_restore"* ]]; then
  cat >/dev/null
  exit 0
fi
`,
  );

  return { dir, binDir, outDir, logFile };
}

function runScript(
  script: string,
  args: string[],
  env: Record<string, string | undefined>,
): { status: number; stdout: string; stderr: string } {
  try {
    const stdout = execFileSync("bash", [script, ...args], {
      cwd: ROOT,
      env: { ...process.env, ...env },
      encoding: "utf-8",
    });
    return { status: 0, stdout, stderr: "" };
  } catch (err: unknown) {
    const execErr = err as { status?: number; stdout?: string | Buffer; stderr?: string | Buffer };
    return {
      status: typeof execErr.status === "number" ? execErr.status : 1,
      stdout: String(execErr.stdout ?? ""),
      stderr: String(execErr.stderr ?? ""),
    };
  }
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

describe("Database backup & restore shell scripts (#2536)", () => {
  const SECRET_ENCODED = "s3cr3t%21P%40ss%2524Word";
  const SECRET_DECODED = "s3cr3t!P@ss%24Word";
  const TEST_DB_URL = `postgresql://ops_admin:${SECRET_ENCODED}@ep-test.us-east-1.aws.neon.tech:5432/secureflow_prod?sslmode=verify-full&channel_binding=require`;

  it("parses DATABASE_URL via env without passing credentials in CLI args or printing URL/password", () => {
    const { binDir, outDir, logFile } = createMockEnv();
    const outFile = path.join(outDir, "neon.dump");

    const res = runScript(BACKUP_SCRIPT, ["--output", outFile], {
      PATH: `${binDir}:${process.env.PATH}`,
      DATABASE_URL: TEST_DB_URL,
    });

    expect(res.status).toBe(0);
    expect(fs.existsSync(outFile)).toBe(true);
    expect(fs.statSync(outFile).mode & 0o777).toBe(0o600);

    const output = res.stdout + res.stderr;
    expect(output).not.toContain(TEST_DB_URL);
    expect(output).not.toContain(SECRET_DECODED);
    expect(output).not.toContain(SECRET_ENCODED);

    const log = fs.readFileSync(logFile, "utf-8");
    const cmdLine = log.split("\n").find((l) => l.startsWith("CMD:pg_dump"))!;
    expect(cmdLine).toBeDefined();
    expect(cmdLine).not.toContain(TEST_DB_URL);
    expect(cmdLine).not.toContain(SECRET_DECODED);

    expect(log).toContain(
      `PGHOST=ep-test.us-east-1.aws.neon.tech|PGPORT=5432|PGUSER=ops_admin|PGPASSWORD=${SECRET_DECODED}|PGDATABASE=secureflow_prod|PGSSLMODE=verify-full|PGCHANNELBINDING=require`,
    );
  });

  it("scrubs database URLs and passwords from failing pg_dump stderr", () => {
    const { binDir, outDir } = createMockEnv({ failPgTool: true });
    const outFile = path.join(outDir, "fail.dump");

    const res = runScript(BACKUP_SCRIPT, ["--output", outFile], {
      PATH: `${binDir}:${process.env.PATH}`,
      DATABASE_URL: TEST_DB_URL,
    });

    expect(res.status).toBe(2);
    expect(res.stderr).toContain("[REDACTED]");
    expect(res.stderr).not.toContain(SECRET_DECODED);
    expect(res.stderr).not.toContain(SECRET_ENCODED);
    expect(res.stderr).not.toContain("ss%24Word");
    expect(res.stderr).not.toContain("ops_admin");
    expect(fs.existsSync(outFile)).toBe(false);
  });

  it("supports Docker Compose backup via --compose", () => {
    const { binDir, outDir, logFile } = createMockEnv();
    const outFile = path.join(outDir, "compose.dump");

    const res = runScript(BACKUP_SCRIPT, ["--compose", "--output", outFile], {
      PATH: `${binDir}:${process.env.PATH}`,
      DATABASE_URL: undefined,
    });

    expect(res.status).toBe(0);
    expect(fs.existsSync(outFile)).toBe(true);
    const log = fs.readFileSync(logFile, "utf-8");
    expect(log).toContain(
      "CMD:docker ARGS:compose exec -T db pg_dump -U secureflow -d secureflow -Fc --no-owner --no-privileges",
    );
    expect(log).toContain("CMD:docker ARGS:compose exec -T db pg_restore --list");
  });

  it("restores into an empty database and blocks non-empty DB without --force", () => {
    const { binDir, outDir, logFile } = createMockEnv({ tableCount: 0 });
    const dumpFile = path.join(outDir, "empty-target.dump");
    fs.writeFileSync(dumpFile, "PGDMP_MOCK_ARCHIVE");

    const emptyRestore = runScript(RESTORE_SCRIPT, ["--file", dumpFile], {
      PATH: `${binDir}:${process.env.PATH}`,
      DATABASE_URL: TEST_DB_URL,
    });

    expect(emptyRestore.status).toBe(0);
    expect(emptyRestore.stdout).toContain("prisma migrate status");
    expect(emptyRestore.stdout + emptyRestore.stderr).not.toContain(SECRET_DECODED);
    expect(fs.readFileSync(logFile, "utf-8")).toContain(
      `CMD:pg_restore ARGS:-d secureflow_prod --no-owner --no-privileges --exit-on-error ${dumpFile}`,
    );

    const nonEmptyEnv = createMockEnv({ tableCount: 18 });
    const blockedRestore = runScript(RESTORE_SCRIPT, ["--file", dumpFile], {
      PATH: `${nonEmptyEnv.binDir}:${process.env.PATH}`,
      DATABASE_URL: TEST_DB_URL,
    });
    expect(blockedRestore.status).toBe(1);
    expect(blockedRestore.stderr).toContain("not empty (18 existing base tables)");
    expect(blockedRestore.stderr).not.toContain(SECRET_DECODED);
    expect(fs.readFileSync(nonEmptyEnv.logFile, "utf-8")).not.toContain("--exit-on-error");

    const forcedRestore = runScript(RESTORE_SCRIPT, ["--file", dumpFile, "--force", "--yes"], {
      PATH: `${nonEmptyEnv.binDir}:${process.env.PATH}`,
      DATABASE_URL: TEST_DB_URL,
    });
    expect(forcedRestore.status).toBe(0);
    expect(fs.readFileSync(nonEmptyEnv.logFile, "utf-8")).toContain("--clean --if-exists");
  });

  it("supports Docker Compose restore via --compose", () => {
    const { binDir, outDir, logFile } = createMockEnv({ tableCount: 0 });
    const dumpFile = path.join(outDir, "compose-restore.dump");
    fs.writeFileSync(dumpFile, "PGDMP_COMPOSE_ARCHIVE");

    const res = runScript(RESTORE_SCRIPT, ["--compose", "--file", dumpFile], {
      PATH: `${binDir}:${process.env.PATH}`,
      DATABASE_URL: undefined,
    });

    expect(res.status).toBe(0);
    const log = fs.readFileSync(logFile, "utf-8");
    expect(log).toContain(
      "CMD:docker ARGS:compose exec -T db pg_restore -U secureflow -d secureflow --no-owner --no-privileges --exit-on-error",
    );
  });

  it("documents backup/restore scripts, Docker Compose, Neon, Supabase, empty-DB restore, and Prisma migrations, and links from README", () => {
    expect(fs.existsSync(DOC_PATH)).toBe(true);
    const doc = fs.readFileSync(DOC_PATH, "utf-8");
    expect(doc).toContain("scripts/backup.sh");
    expect(doc).toContain("scripts/restore.sh");
    expect(doc).toContain("Docker Compose");
    expect(doc).toContain("Neon");
    expect(doc).toContain("Supabase");
    expect(doc).toContain("empty database");
    expect(doc).toContain("npx prisma migrate status");
    expect(doc).toContain("npx prisma migrate deploy");

    const readme = fs.readFileSync(README_PATH, "utf-8");
    expect(readme).toContain("./docs/backup-restore.md");
  });
});
