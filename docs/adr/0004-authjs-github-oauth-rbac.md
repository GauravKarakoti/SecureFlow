# ADR-0004: Authentication & RBAC via Auth.js (NextAuth v5)

- **Status:** Accepted
- **Date:** 2026-12-11
- **Decision Owners:** SecureFlow Security & Auth Maintainers

## Context

SecureFlow interacts with GitHub in two distinct ways: authenticating human operators into the Mission Control web dashboard and authorizing background scans against installed repositories. Conflating user OAuth tokens with repository scanning permissions risks over-privileged user sessions or failing scans when a single user leaves a repository. At the same time, edge routes, API endpoints, and personal API tokens require RBAC checks, CSRF protection, and safe local mock sign-in for contributors without GitHub OAuth credentials.

## Decision

Use **Auth.js (`next-auth` v5)** with GitHub OAuth and stateless JWT sessions (`src/auth.config.ts`, `src/auth.ts`), cleanly separated from **GitHub App installation tokens** used by the scanner worker:

- **User Identity (`src/auth.config.ts`, `src/auth.ts`):** Authenticates dashboard users via GitHub OAuth, minting signed JWT sessions (`useSecureCookies` via `src/lib/security/auth-cookies.ts`) carrying `userId`, `codename`, global `roles`, `organizationRole`, and `preferredLocale`.
- **Edge & Handler Guards (`src/proxy.ts`, `src/lib/auth/permissions.ts`, `src/lib/auth/org-role.ts`):**
  - `src/proxy.ts` enforces same-origin CSRF validation on mutating requests (`src/lib/security/csrf.ts`), IP rate limiting (`src/lib/api-rate-limit-policy.ts`), admin route protection, and onboarding checks while bypassing static/health/metadata/webhook routes cleanly.
  - Individual routes verify user ownership and workspace/RBAC capabilities (`can(user, resource, permission)`) rather than relying solely on middleware.
- **GitHub App Separation:** Webhook processing and PR Check Runs use short-lived GitHub App installation tokens derived from `GITHUB_APP_ID` + `GITHUB_PRIVATE_KEY`, never a user's OAuth token.
- **Controlled Mock Auth (`src/lib/mock-auth.ts`):** Enables local/CI Playwright and UI development via `NEXT_PUBLIC_MOCK_AUTH=true` & `ALLOW_MOCK_AUTH=true`, strictly disabled when `NODE_ENV === "production"` unless explicitly allowed for non-prod test builds.

## Alternatives Considered

- **Pure Database Sessions Checked on Every Edge Request:** Rejected because edge runtime middleware with `@auth/prisma-adapter` adds latency and database coupling on every navigation; JWT sessions allow fast verification while Prisma still backs users and personal API tokens.
- **Using User OAuth Tokens for PR Scanning:** Rejected because user tokens inherit broad personal scopes and break when team members rotate or leave an organization.

## Consequences

### Positive

- Least-privilege separation between human dashboard access and automated PR scanning.
- Zero-credential local dashboard UI development via controlled mock sessions.
- Consistent role/organization permission checks enforced at both middleware and API route levels.

### Trade-offs & Mitigations

- JWT session claims (`codename`, `roles`) can briefly trail database updates; session `jwt` callbacks refresh on `"update"` triggers and authorization-critical checks verify DB state when needed (`resolveUserWithOrgRole`).
- Requires strict `AUTH_SECRET` validation at boot (`src/lib/env.ts`) and keeping `ALLOW_MOCK_AUTH=false` in production deployments.

## Related Files & References

- `src/auth.config.ts`, `src/auth.ts`, `src/proxy.ts`, `src/lib/mock-auth.ts`
- `src/lib/auth/permissions.ts`, `src/lib/auth/org-role.ts`, `src/lib/security/auth-cookies.ts`
- [Fork Pull Request Security](../fork-pull-requests.md)
