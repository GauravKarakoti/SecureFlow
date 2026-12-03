import prisma from "../src/lib/prisma";
import crypto from "crypto";

/**
 * Benchmark Seed Script: Generates a large dataset of findings (5,000 records)
 * for testing server-side pagination, sorting, and filtering under heavy loads.
 */
export async function seedLargeFindings(totalCount = 5000) {
  console.log(`🚀 Starting large sample dataset seed (${totalCount.toLocaleString()} findings)...`);
  const startTime = Date.now();

  // 1. Get or create benchmark test user
  let user = await prisma.user.findFirst({
    where: { email: "perf-test@secureflow.dev" },
  });
  if (!user) {
    user = await prisma.user.create({
      data: {
        email: "perf-test@secureflow.dev",
        name: "Performance Benchmark User",
        codename: "PerfTester",
      },
    });
  }

  // 2. Get or create benchmark repository
  let repo = await prisma.repository.findFirst({
    where: { fullName: "secureflow-benchmark/large-mono-repo", userId: user.id },
  });
  if (!repo) {
    repo = await prisma.repository.create({
      data: {
        githubId: BigInt(99990001),
        fullName: "secureflow-benchmark/large-mono-repo",
        owner: "secureflow-benchmark",
        userId: user.id,
      },
    });
  }

  // 3. Get or create pull request
  let pr = await prisma.pullRequest.findFirst({
    where: { repositoryId: repo.id, prNumber: 101 },
  });
  if (!pr) {
    pr = await prisma.pullRequest.create({
      data: {
        githubId: BigInt(99990002),
        prNumber: 101,
        title: "Large Benchmark PR (#101)",
        repositoryId: repo.id,
      },
    });
  }

  // 4. Get or create scan result
  let scan = await prisma.scanResult.findFirst({
    where: { pullRequestId: pr.id },
  });
  if (!scan) {
    scan = await prisma.scanResult.create({
      data: {
        pullRequestId: pr.id,
        riskScore: 92,
        policyDecision: "BLOCK",
      },
    });
  }

  const severities = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"] as const;
  const types = ["SECRET", "VULNERABILITY", "MISCONFIG"] as const;
  const sampleFiles = [
    "src/auth/jwt-authenticator.ts",
    "src/lib/database/connection-pool.ts",
    "src/server/api/v1/billing.ts",
    "src/services/payment-gateway.ts",
    "src/crypto/encryption-vault.ts",
    "infra/terraform/aws-s3-buckets.tf",
    "infra/k8s/production-ingress.yaml",
    "docker/Dockerfile.production",
    "src/routes/admin/users.ts",
    "src/utils/sanitizer.ts",
  ];

  const batchSize = 1000;
  const totalBatches = Math.ceil(totalCount / batchSize);

  for (let b = 0; b < totalBatches; b++) {
    const currentBatchSize = Math.min(batchSize, totalCount - b * batchSize);
    const data = [];

    for (let i = 0; i < currentBatchSize; i++) {
      const idx = b * batchSize + i;
      const severity = severities[idx % severities.length]!;
      const type = types[idx % types.length]!;
      const fileLocation = sampleFiles[idx % sampleFiles.length]!;
      const lineStart = 1 + (idx % 250);
      const lineEnd = lineStart + (idx % 3);

      const snippet =
        type === "SECRET"
          ? `const apiKey_${idx} = "sk_live_${crypto.randomBytes(16).toString("hex")}";`
          : type === "VULNERABILITY"
            ? `const query = "SELECT * FROM users WHERE token = '" + rawToken_${idx} + "';";`
            : `allowed_origins = ["*"] // Insecure wildcard CORS policy #${idx}`;

      const fingerprint = crypto
        .createHash("sha256")
        .update(`seed:${repo.id}:${fileLocation}:${idx}:${severity}`)
        .digest("hex");

      const createdDaysAgo = idx % 90;
      const createdAt = new Date(Date.now() - createdDaysAgo * 86400000 - (idx % 86400000));

      data.push({
        scanResultId: scan.id,
        type,
        severity,
        fileLocation,
        lineStart,
        lineEnd,
        codeSnippet: snippet,
        explanation: `Automated vulnerability classification for benchmark finding #${idx + 1} (${severity} ${type}).`,
        remediation: `Use parameterized statements, secrets manager integration, or strict CORS origins.`,
        fingerprint,
        cwe: type === "SECRET" ? "CWE-798" : type === "VULNERABILITY" ? "CWE-89" : "CWE-16",
        isBaseline: idx % 4 === 0,
        createdAt,
      });
    }

    await prisma.finding.createMany({
      data,
      skipDuplicates: true,
    });

    console.log(
      `  ✓ Inserted batch ${b + 1}/${totalBatches} (${Math.min((b + 1) * batchSize, totalCount).toLocaleString()} / ${totalCount.toLocaleString()})`,
    );
  }

  const durationSec = ((Date.now() - startTime) / 1000).toFixed(2);
  console.log(
    `✨ Successfully generated ${totalCount.toLocaleString()} findings in ${durationSec}s.`,
  );
}

/**
 * Generates synthetic AuditLog entries in batches of 1,000 for pagination
 * and composite-index benchmarking on `/dashboard/audit`.
 */
export async function seedLargeAuditLogs(totalCount = 100_000) {
  console.log(`🚀 Starting batch seed of ${totalCount.toLocaleString()} audit logs...`);
  const startTime = Date.now();

  let user = await prisma.user.findFirst();
  if (!user) {
    user = await prisma.user.create({
      data: {
        email: "benchmark-seed@secureflow.dev",
        name: "Benchmark Seed User",
        role: "USER",
      },
    });
  }

  const actions = [
    "PR_SCAN_COMPLETED",
    "FINDING_DISMISSED",
    "FINDING_AUTO_FIXED",
    "POLICY_EVALUATED",
    "RULE_TRIGGERED",
  ];
  const decisions = ["ALLOW", "BLOCK", "WARN", "INFO"];
  const resources = [
    "secureflow/benchmark-monorepo",
    "src/auth/jwt.ts",
    "src/api/payments.ts",
    "src/db/queries.ts",
  ];

  const batchSize = 1000;
  const totalBatches = Math.ceil(totalCount / batchSize);

  for (let b = 0; b < totalBatches; b++) {
    const currentBatchCount = Math.min(batchSize, totalCount - b * batchSize);
    const data = [];

    for (let i = 0; i < currentBatchCount; i++) {
      const idx = b * batchSize + i;
      const daysAgo = idx % 90;
      const timestamp = new Date(Date.now() - daysAgo * 86400000 - (idx % 86400000));
      data.push({
        userId: user.id,
        action: actions[idx % actions.length]!,
        resource: `${resources[idx % resources.length]!}#${idx + 1}`,
        decision: decisions[idx % decisions.length]!,
        timestamp,
        metadata: {
          seeded: true,
          batch: b + 1,
          sequence: idx + 1,
        },
      });
    }

    await prisma.auditLog.createMany({
      data,
      skipDuplicates: true,
    });
  }

  const durationSec = ((Date.now() - startTime) / 1000).toFixed(2);
  console.log(
    `✨ Successfully generated ${totalCount.toLocaleString()} audit logs in ${durationSec}s.`,
  );
}

/**
 * Seeds both large Findings and AuditLog datasets (default 100,000 each).
 */
export async function seedLargeDataset(findingsCount = 100_000, auditCount = findingsCount) {
  await seedLargeFindings(findingsCount);
  await seedLargeAuditLogs(auditCount);
}

// Allow CLI invocation: npx tsx scripts/seed-large-findings.ts --count=100000
if (process.argv[1]?.includes("seed-large-findings")) {
  const largeFlag = process.argv.includes("--large");
  const countArg = process.argv.find((a) => a.startsWith("--count="));
  const auditCountArg = process.argv.find((a) => a.startsWith("--audit-count="));
  const rawCount = countArg ? countArg.split("=")[1] : process.env.COUNT;
  const rawAuditCount = auditCountArg ? auditCountArg.split("=")[1] : process.env.AUDIT_COUNT;
  const count = rawCount ? parseInt(rawCount, 10) : largeFlag ? 100_000 : 5000;
  const auditCount = rawAuditCount ? parseInt(rawAuditCount, 10) : largeFlag ? count : 0;

  const task = auditCount > 0 ? seedLargeDataset(count, auditCount) : seedLargeFindings(count);

  task
    .then(() => process.exit(0))
    .catch((err) => {
      console.error("❌ Seeding failed:", err);
      process.exit(1);
    });
}
