# Architecture Decision Records (ADRs)

Architecture Decision Records capture the key technical choices behind SecureFlow—what problem we faced, what options we evaluated, why we picked the current design, and what trade-offs contributors and operators should keep in mind.

To propose a new ADR, copy [the ADR template](./template.md) and follow the guidelines in [CONTRIBUTING.md](../../CONTRIBUTING.md#-architecture-decision-records-adrs).

## Index

| ID                                                            | Title                                                | Status   | Summary                                                                                                                                                 |
| ------------------------------------------------------------- | ---------------------------------------------------- | -------- | ------------------------------------------------------------------------------------------------------------------------------------------------------- |
| [ADR-0001](./0001-bullmq-redis-queue-worker.md)               | Asynchronous PR Scanning with BullMQ & Redis Workers | Accepted | Decouples webhook ingestion from scanning using Redis-backed BullMQ queues, locks, DLQs, and an inline fallback.                                        |
| [ADR-0002](./0002-multi-provider-genkit-llm-orchestration.md) | Multi-Provider LLM Orchestration via Genkit          | Accepted | Standardizes AI flows on Genkit with Groq default cloud inference, OpenAI-compatible local/private providers, redaction, and circuit breakers.          |
| [ADR-0003](./0003-postgresql-prisma-orm.md)                   | PostgreSQL & Prisma ORM Persistence Layer            | Accepted | Stores repositories, findings, scan telemetry, and HMAC audit trails in PostgreSQL via Prisma ORM, `@prisma/adapter-pg`, and CI migration safety gates. |
| [ADR-0004](./0004-authjs-github-oauth-rbac.md)                | Authentication & RBAC via Auth.js (NextAuth v5)      | Accepted | Separates dashboard user sign-in (GitHub OAuth + JWT sessions + RBAC) from repository access (GitHub App tokens) with CSRF and mock-auth controls.      |
