# syntax=docker/dockerfile:1.7
# ============================================================================
# SecureFlow — Next.js Standalone Production Dockerfile (#478)
#
# Multi-stage build leveraging `output: 'standalone'` in next.config.ts.
# Next.js output tracing produces a self-contained `.next/standalone` bundle.
# The final `runner` stage copies only standalone server artifacts, static
# assets, public files, and a minimal Prisma CLI layer for startup migrations.
#
# Multi-stage targets:
#   1. deps       — install npm dependencies with build caching
#   2. builder    — prisma generate & next build with DOCKER_BUILD=true
#   3. prisma-cli — isolated Prisma CLI installation for startup migrations
#   4. migrator   — one-shot job that applies DB migrations
#   5. runner     — minimal non-root execution container
# ============================================================================
# Base image digest pinning & how to update:
#   All Node.js stages below pin `node:22-alpine` by immutable sha256 digest
#   so builds are bit-for-bit reproducible and immune to mutable tag shifts.
#
#   To update the pinned base image digest:
#     1. Inspect the current multi-arch manifest list digest:
#          docker buildx imagetools inspect node:22-alpine
#        (or: docker manifest inspect --verbose node:22-alpine)
#     2. Copy the top-level manifest list `Digest: sha256:...`.
#     3. Update every `FROM node:22-alpine@sha256:...` line in this file so all
#        stages use the exact same digest, then rebuild and run verification:
#          docker compose build && npm test -- tests/docker-verification.test.ts
# ============================================================================


# ----------------------------------------------------------------------------
# 1. deps — install node_modules (cached unless package*.json changes)
# ----------------------------------------------------------------------------
FROM node:22-alpine@sha256:d2166de198f26e17e5a442f537754dd616ab069c47cc57b889310a717e0abbf9 AS deps
RUN apk update && apk upgrade --no-cache && apk add --no-cache libc6-compat
WORKDIR /app

# Copy lockfile + package.json first for maximum layer caching.
COPY package.json package-lock.json* ./

# The root `postinstall` generates the Prisma client and the API client, and this stage
# does not copy the files it needs. Remove only that hook from this stage's package.json
# (not `--ignore-scripts`), so dependencies still run their own install scripts.
# The builder stage runs `prisma generate` after `COPY . .`.
RUN npm pkg delete scripts.postinstall

# `npm ci` respects the lockfile exactly. Mount build cache to speed up dependency installs.
RUN --mount=type=cache,target=/root/.npm npm ci --legacy-peer-deps


# ----------------------------------------------------------------------------
# 2. builder — compile the Next.js app and emit the standalone bundle
# ----------------------------------------------------------------------------
FROM node:22-alpine@sha256:d2166de198f26e17e5a442f537754dd616ab069c47cc57b889310a717e0abbf9 AS builder
RUN apk update && apk upgrade --no-cache && apk add --no-cache libc6-compat
WORKDIR /app

# Bring in installed deps from the `deps` stage.
COPY --from=deps /app/node_modules ./node_modules

# Copy application source.
COPY . .

# Provide a build-time .env so `next build` can inline any
# NEXT_PUBLIC_* vars. Runtime secrets come from the compose env_file.
COPY .env.example .env

# Build-time env. Next.js inlines NEXT_PUBLIC_* at build time, so this
# must be `production` for proper tree-shaking and React production build.
ENV NODE_ENV=production
ENV NEXT_TELEMETRY_DISABLED=1

# Build-time version metadata injection (#1896)
ARG GIT_COMMIT_SHA=""
ARG BUILD_DATE=""
ARG APP_VERSION=""
ENV GIT_COMMIT_SHA=${GIT_COMMIT_SHA}
ENV BUILD_DATE=${BUILD_DATE}
ENV APP_VERSION=${APP_VERSION}
ENV NEXT_PUBLIC_GIT_COMMIT_SHA=${GIT_COMMIT_SHA}
ENV NEXT_PUBLIC_BUILD_DATE=${BUILD_DATE}
ENV NEXT_PUBLIC_APP_VERSION=${APP_VERSION}

# Tell next.config.ts to enable `output: 'standalone'` for this Docker build.
# Without this flag, `output` is omitted and no `.next/standalone` bundle is
# produced — which is the desired behavior for local dev/build/start, but
# would break the runner stage below (it copies from .next/standalone).
ENV DOCKER_BUILD=true

# Generate the Prisma client, build Next.js, and strip static source maps
# before copying into `runner` so deleted .map files never bloat runtime layers.
# With DOCKER_BUILD=true set above, `next build` produces `.next/standalone`.
RUN --mount=type=cache,target=/root/.npm npx prisma generate && npx next build \
 && find ./.next/static -name "*.map" -type f -delete 2>/dev/null || true

RUN node scripts/bundle-runtime-scripts.mjs


# ----------------------------------------------------------------------------
# 3. prisma-cli — isolated, independently-cacheable Prisma CLI layer
#
# Used only at container startup to run `prisma migrate deploy`. Kept
# separate from the app's node_modules so the runtime dependency tree
# stays exactly what Next's output tracing produced, and so this layer
# is cached independently of app source changes.
# ----------------------------------------------------------------------------
FROM node:22-alpine@sha256:d2166de198f26e17e5a442f537754dd616ab069c47cc57b889310a717e0abbf9 AS prisma-cli
RUN apk update && apk upgrade --no-cache
WORKDIR /opt/prisma-cli
RUN --mount=type=cache,target=/root/.npm npm init -y \
 && npm install --omit=dev --ignore-scripts --no-audit --no-fund \
      dotenv@16.6.1 prisma@7.10.1 \
 && chown -R node:node /opt/prisma-cli

# 4. migrator: one-shot job that applies DB migrations (not shipped in runner)
FROM prisma-cli AS migrator
WORKDIR /app
RUN chown node:node /app
ENV NODE_PATH=/opt/prisma-cli/node_modules
COPY --chown=node:node prisma ./prisma
COPY --chown=node:node prisma.config.ts ./prisma.config.ts
COPY --chown=node:node --chmod=0755 entrypoint.sh ./entrypoint.sh
USER node
ENTRYPOINT ["./entrypoint.sh"]
CMD ["node", "/opt/prisma-cli/node_modules/prisma/build/index.js", "migrate", "deploy"]


# ----------------------------------------------------------------------------
# 5. runner — minimal runtime image
# ----------------------------------------------------------------------------
FROM node:22-alpine@sha256:d2166de198f26e17e5a442f537754dd616ab069c47cc57b889310a717e0abbf9 AS runner
RUN apk update && apk upgrade --no-cache
WORKDIR /app

ENV NODE_ENV=production
ENV PORT=9002
ENV HOSTNAME=0.0.0.0
ENV NEXT_TELEMETRY_DISABLED=1

ARG GIT_COMMIT_SHA=""
ARG BUILD_DATE=""
ARG APP_VERSION=""
ENV GIT_COMMIT_SHA=${GIT_COMMIT_SHA}
ENV BUILD_DATE=${BUILD_DATE}
ENV APP_VERSION=${APP_VERSION}

# Dedicated non-root user. A compromised Next.js process should not have
# root inside the container.
RUN addgroup --system --gid 1001 nodejs \
 && adduser --system --uid 1001 nextjs


# --- Standalone Next.js server ---------------------------------------------
# `.next/standalone` is a self-contained bundle produced by `output: 'standalone'`
# (enabled via DOCKER_BUILD=true in the builder stage above).
# It includes its own minimal node_modules — no need to copy the full tree.
COPY --from=builder --chown=nextjs:nodejs /app/.next/standalone ./

# Static assets are NOT bundled in standalone — copy them explicitly.
# Source maps (*.map) were already removed in `builder`.
COPY --from=builder --chown=nextjs:nodejs /app/.next/static ./.next/static

# Public folder is served as-is by Next.js — also not in standalone.
COPY --from=builder --chown=nextjs:nodejs /app/public ./public


# --- Generated Prisma client runtime artifacts -----------------------------
COPY --from=builder --chown=nextjs:nodejs /app/node_modules/.prisma ./node_modules/.prisma
COPY --from=builder --chown=nextjs:nodejs /app/node_modules/@prisma/client ./node_modules/@prisma/client

COPY --from=builder --chown=nextjs:nodejs /app/build/scripts ./scripts

# --- Startup script (runs migrations then starts the server) ---------------
COPY --chown=nextjs:nodejs --chmod=0755 entrypoint.sh ./entrypoint.sh

USER nextjs

EXPOSE 9002

# Liveness probe — Next.js responds 200 OK when the server process is up at `/api/health`
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
  CMD wget -q --spider http://127.0.0.1:9002/api/health || exit 1

# entrypoint.sh resolves secrets and executes node server.js.
ENTRYPOINT ["./entrypoint.sh"]
