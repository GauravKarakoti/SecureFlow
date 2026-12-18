import type { FileChange } from "@/lib/armor/scanner";

export type SafeCorpusCategory =
  "express" | "flask" | "django" | "fastapi" | "typescript" | "config";

export interface SafeCorpusSnippet {
  id: string;
  category: SafeCorpusCategory;
  description: string;
  filename: string;
  content: string;
}

/**
 * Wraps a raw source snippet as a newly added unified-diff `FileChange`
 * so both diff-based rules and full-content analyzers evaluate every line.
 */
export function toAddedFileChange(filename: string, content: string): FileChange {
  const normalized = content.replace(/\r\n/g, "\n");
  const lines = normalized.split("\n");
  const patch = [`@@ -0,0 +1,${lines.length} @@`, ...lines.map((line) => `+${line}`)].join("\n");

  return {
    filename,
    patch,
    content: normalized,
  };
}

/**
 * Curated corpus of realistic, production-safe code patterns across Express,
 * Flask, Django, FastAPI, plain TypeScript, and build/CI configuration files.
 * Every registered deterministic rule suite must emit zero findings on this corpus.
 */
export const SAFE_CORPUS_SNIPPETS: readonly SafeCorpusSnippet[] = [
  // ── Express (8 snippets) ────────────────────────────────────────────────────
  {
    id: "express-cors-allowlist",
    category: "express",
    description: "Express CORS middleware using an explicit origin allowlist with credentials",
    filename: "apps/api/src/middleware/cors.ts",
    content: `import cors from "cors";

const TRUSTED_ORIGINS = new Set<string>([
  "https://app.example.com",
  "https://admin.example.com",
]);

export const corsMiddleware = cors({
  origin(origin, callback) {
    if (!origin || TRUSTED_ORIGINS.has(origin)) {
      callback(null, true);
      return;
    }
    callback(new Error("Origin not allowed by CORS policy"));
  },
  credentials: true,
  methods: ["GET", "POST", "PUT", "DELETE"],
});`,
  },
  {
    id: "express-session-cookie",
    category: "express",
    description: "Express session cookie middleware with secure defaults and env secret",
    filename: "apps/api/src/middleware/session.ts",
    content: `import session from "express-session";

export function createSessionMiddleware(sessionSecret: string) {
  return session({
    name: "sf_sid",
    secret: sessionSecret,
    resave: false,
    saveUninitialized: false,
    cookie: {
      httpOnly: true,
      secure: true,
      sameSite: "lax",
      maxAge: 1000 * 60 * 60,
    },
  });
}`,
  },
  {
    id: "express-error-handler",
    category: "express",
    description: "Express centralized error middleware omitting stack traces from responses",
    filename: "apps/api/src/middleware/error-handler.ts",
    content: `import type { NextFunction, Request, Response } from "express";

export function apiErrorHandler(
  err: Error & { statusCode?: number },
  req: Request,
  res: Response,
  _next: NextFunction,
) {
  const status = err.statusCode && err.statusCode >= 400 ? err.statusCode : 500;
  console.error("Request failed", { path: req.path, status, message: err.message });
  res.status(status).json({
    error: status >= 500 ? "Internal server error" : "Request could not be completed",
  });
}`,
  },
  {
    id: "express-safe-redirect",
    category: "express",
    description: "Express post-login redirect restricted to relative route allowlist",
    filename: "apps/api/src/routes/auth-redirect.ts",
    content: `import type { Request, Response } from "express";

const ALLOWED_RETURN_PATHS = new Set(["/dashboard", "/settings", "/projects"]);

export function handleAuthReturn(req: Request, res: Response) {
  const requested = typeof req.query.next === "string" ? req.query.next : "/dashboard";
  const target = ALLOWED_RETURN_PATHS.has(requested) ? requested : "/dashboard";
  res.redirect(target);
}`,
  },
  {
    id: "express-outbound-fetch",
    category: "express",
    description: "Express outbound webhook delivery checking HTTPS and host allowlist",
    filename: "apps/api/src/services/webhook-client.ts",
    content: `const ALLOWED_WEBHOOK_HOSTS = new Set(["hooks.slack.com", "api.github.com"]);

export async function dispatchStatusWebhook(endpoint: string, payload: Record<string, unknown>) {
  const parsed = new URL(endpoint);
  if (parsed.protocol !== "https:" || !ALLOWED_WEBHOOK_HOSTS.has(parsed.hostname)) {
    throw new Error("Disallowed webhook destination");
  }
  return fetch(parsed.toString(), {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(payload),
  });
}`,
  },
  {
    id: "express-safe-download",
    category: "express",
    description: "Express artifact download checking path containment under root directory",
    filename: "apps/api/src/routes/downloads.ts",
    content: `import fs from "node:fs";
import path from "node:path";
import type { Request, Response } from "express";

const ARTIFACT_ROOT = path.resolve("/var/lib/secureflow/artifacts");

export function downloadArtifact(req: Request, res: Response) {
  const safeName = path.basename(String(req.params.file || ""));
  const resolved = path.resolve(ARTIFACT_ROOT, safeName);
  if (!resolved.startsWith(ARTIFACT_ROOT + path.sep)) {
    res.status(400).json({ error: "Invalid file path" });
    return;
  }
  fs.createReadStream(resolved).pipe(res);
}`,
  },
  {
    id: "express-jwt-middleware",
    category: "express",
    description: "Express bearer JWT verification pinned to HS256 with env signing key",
    filename: "apps/api/src/middleware/jwt-auth.ts",
    content: `import jwt from "jsonwebtoken";
import type { NextFunction, Request, Response } from "express";

export function verifyBearerJwt(req: Request, res: Response, next: NextFunction) {
  const signingKey = process.env.JWT_SIGNING_KEY;
  if (!signingKey) {
    res.status(500).json({ error: "Server configuration missing" });
    return;
  }
  const token = req.headers.authorization?.replace(/^Bearer\\s+/i, "");
  if (!token) {
    res.status(401).json({ error: "Missing token" });
    return;
  }
  jwt.verify(token, signingKey, { algorithms: ["HS256"], issuer: "secureflow" });
  next();
}`,
  },
  {
    id: "express-safe-merge",
    category: "express",
    description: "Express settings updater copying explicit allowed keys with Object.hasOwn",
    filename: "apps/api/src/routes/preferences.ts",
    content: `const ALLOWED_PREFERENCE_KEYS = new Set(["theme", "timezone", "digestFrequency"]);

export function mergePreferences(
  current: Record<string, string>,
  incoming: Record<string, unknown>,
): Record<string, string> {
  const next: Record<string, string> = { ...current };
  for (const key of Object.keys(incoming)) {
    if (!ALLOWED_PREFERENCE_KEYS.has(key) || !Object.hasOwn(incoming, key)) {
      continue;
    }
    const value = incoming[key];
    if (typeof value === "string") {
      next[key] = value;
    }
  }
  return next;
}`,
  },

  // ── Flask (7 snippets) ──────────────────────────────────────────────────────
  {
    id: "flask-cors-allowlist",
    category: "flask",
    description: "Flask-CORS initialized with explicit production origins",
    filename: "services/flask_api/extensions.py",
    content: `from flask import Flask
from flask_cors import CORS

TRUSTED_ORIGINS = [
    "https://console.example.com",
    "https://portal.example.com",
]

def configure_cors(app: Flask) -> None:
    CORS(app, resources={r"/api/*": {"origins": TRUSTED_ORIGINS}}, supports_credentials=True)`,
  },
  {
    id: "flask-session-cookie",
    category: "flask",
    description: "Flask cookie setter enforcing httponly, secure, and SameSite=Lax",
    filename: "services/flask_api/cookies.py",
    content: `from flask import Response, make_response

def set_session_cookie(token: str) -> Response:
    response = make_response({"status": "authenticated"})
    response.set_cookie(
        "sf_session",
        token,
        httponly=True,
        secure=True,
        samesite="Lax",
        max_age=3600,
    )
    return response`,
  },
  {
    id: "flask-error-handler",
    category: "flask",
    description: "Flask error handler returning safe JSON payload and running with debug=False",
    filename: "services/flask_api/app.py",
    content: `from flask import Flask, jsonify

app = Flask(__name__)

@app.errorhandler(500)
def handle_internal_error(_error: Exception):
    return jsonify({"error": "Unexpected server error"}), 500

def start_server() -> None:
    app.run(host="127.0.0.1", port=8000, debug=False)`,
  },
  {
    id: "flask-safe-redirect",
    category: "flask",
    description: "Flask redirect using url_for internal endpoint names",
    filename: "services/flask_api/navigation.py",
    content: `from flask import redirect, url_for

SAFE_ROUTES = {"home": "main.index", "billing": "main.billing"}

def redirect_to_section(section: str):
    endpoint = SAFE_ROUTES.get(section, "main.index")
    return redirect(url_for(endpoint))`,
  },
  {
    id: "flask-outbound-client",
    category: "flask",
    description: "Flask outbound HTTP client pinned to trusted GitHub REST host",
    filename: "services/flask_api/github_client.py",
    content: `import requests

GITHUB_API_BASE = "https://api.github.com"

def fetch_public_zen(timeout_seconds: int = 5) -> str:
    response = requests.get(f"{GITHUB_API_BASE}/zen", timeout=timeout_seconds)
    response.raise_for_status()
    return response.text`,
  },
  {
    id: "flask-safe-files",
    category: "flask",
    description: "Flask static report download using send_from_directory",
    filename: "services/flask_api/reports.py",
    content: `from pathlib import Path
from flask import abort, send_from_directory

REPORTS_DIR = Path("/srv/secureflow/reports").resolve()

def serve_named_report(report_id: str):
    if not report_id.isalnum():
        abort(400)
    return send_from_directory(str(REPORTS_DIR), f"{report_id}.json", as_attachment=True)`,
  },
  {
    id: "flask-crypto-hmac",
    category: "flask",
    description:
      "Flask webhook signature verification using SHA-256 HMAC and constant-time compare",
    filename: "services/flask_api/webhook_verify.py",
    content: `import hashlib
import hmac
import secrets

def generate_csrf_nonce() -> str:
    return secrets.token_urlsafe(32)

def verify_github_signature(secret_bytes: bytes, body: bytes, signature_header: str) -> bool:
    digest = "sha256=" + hmac.new(secret_bytes, body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(digest, signature_header)`,
  },

  // ── Django (6 snippets) ─────────────────────────────────────────────────────
  {
    id: "django-prod-settings",
    category: "django",
    description:
      "Django production settings reading SECRET_KEY from environment with secure cookies",
    filename: "services/django_portal/config/settings.py",
    content: `import os

DEBUG = False
SECRET_KEY = os.environ["DJANGO_SECRET_KEY"]
ALLOWED_HOSTS = ["portal.example.com", "api.example.com"]
CORS_ALLOWED_ORIGINS = ["https://portal.example.com"]
SESSION_COOKIE_SECURE = True
SESSION_COOKIE_HTTPONLY = True
CSRF_COOKIE_SECURE = True
CSRF_COOKIE_HTTPONLY = True`,
  },
  {
    id: "django-orm-queries",
    category: "django",
    description: "Django ORM filtering without raw string interpolation",
    filename: "services/django_portal/scans/queries.py",
    content: `def list_recent_scans(scan_model, org_id: str, limit: int = 25):
    bounded_limit = max(1, min(limit, 100))
    return list(
        scan_model.objects.filter(organization_id=org_id, archived=False)
        .order_by("-created_at")[:bounded_limit]
    )`,
  },
  {
    id: "django-safe-redirect",
    category: "django",
    description: "Django redirect guarded with url_has_allowed_host_and_scheme",
    filename: "services/django_portal/accounts/views.py",
    content: `from django.shortcuts import redirect
from django.utils.http import url_has_allowed_host_and_scheme

def post_login_redirect(request):
    candidate = request.GET.get("next", "/dashboard/")
    if url_has_allowed_host_and_scheme(
        url=candidate,
        allowed_hosts={request.get_host()},
        require_https=request.is_secure(),
    ):
        return redirect(candidate)
    return redirect("/dashboard/")`,
  },
  {
    id: "django-safe-deserialization",
    category: "django",
    description: "Django policy parser using json.loads and yaml.safe_load",
    filename: "services/django_portal/policies/parser.py",
    content: `import json
import yaml

def parse_policy_document(raw_text: str, fmt: str) -> dict:
    if fmt == "json":
        parsed = json.loads(raw_text)
    else:
        parsed = yaml.safe_load(raw_text)
    if not isinstance(parsed, dict):
        raise ValueError("Policy document must be a mapping")
    return parsed`,
  },
  {
    id: "django-error-view",
    category: "django",
    description: "Django JSON error view logging message without exposing stack trace",
    filename: "services/django_portal/core/exceptions.py",
    content: `import logging
from django.http import JsonResponse

logger = logging.getLogger(__name__)

def server_error_view(request):
    logger.error("Unhandled request failure path=%s", request.path)
    return JsonResponse({"error": "Internal server error"}, status=500)`,
  },
  {
    id: "django-safe-media",
    category: "django",
    description: "Django export path validation enforcing MEDIA_ROOT prefix",
    filename: "services/django_portal/exports/storage.py",
    content: `from pathlib import Path

MEDIA_ROOT = Path("/srv/django/media").resolve()

def resolve_export_file(filename: str) -> Path:
    safe_name = Path(filename).name
    target = (MEDIA_ROOT / safe_name).resolve()
    target.relative_to(MEDIA_ROOT)
    return target`,
  },

  // ── FastAPI (6 snippets) ────────────────────────────────────────────────────
  {
    id: "fastapi-cors-middleware",
    category: "fastapi",
    description: "FastAPI CORSMiddleware with explicit trusted origins",
    filename: "services/fastapi_edge/main.py",
    content: `from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

app = FastAPI(title="SecureFlow Edge API")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["https://app.example.com"],
    allow_credentials=True,
    allow_methods=["GET", "POST"],
    allow_headers=["Authorization", "Content-Type"],
)`,
  },
  {
    id: "fastapi-jwt-auth",
    category: "fastapi",
    description: "FastAPI JWT dependency verifying RS256 signatures from environment public key",
    filename: "services/fastapi_edge/auth.py",
    content: `import os
import jwt
from fastapi import Depends, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

bearer_scheme = HTTPBearer()

def verify_token(creds: HTTPAuthorizationCredentials = Depends(bearer_scheme)) -> dict:
    public_key = os.environ["JWT_PUBLIC_KEY"]
    try:
        return jwt.decode(
            creds.credentials,
            public_key,
            algorithms=["RS256"],
            audience="secureflow-api",
        )
    except jwt.InvalidTokenError as exc:
        raise HTTPException(status_code=401, detail="Invalid bearer token") from exc`,
  },
  {
    id: "fastapi-cookies",
    category: "fastapi",
    description: "FastAPI response cookie configured with HttpOnly, Secure, and SameSite=strict",
    filename: "services/fastapi_edge/session.py",
    content: `from fastapi import Response

def attach_session_cookie(response: Response, session_id: str) -> None:
    response.set_cookie(
        key="edge_session",
        value=session_id,
        httponly=True,
        secure=True,
        samesite="strict",
        max_age=1800,
    )`,
  },
  {
    id: "fastapi-httpx-client",
    category: "fastapi",
    description: "FastAPI async client making TLS-verified call to a fixed public API origin",
    filename: "services/fastapi_edge/clients/status.py",
    content: `import httpx

STATUS_ENDPOINT = "https://status.github.com/api/v2/status.json"

async def fetch_upstream_status() -> dict:
    async with httpx.AsyncClient(timeout=5.0, verify=True) as client:
        response = await client.get(STATUS_ENDPOINT)
        response.raise_for_status()
        return response.json()`,
  },
  {
    id: "fastapi-exception-handler",
    category: "fastapi",
    description: "FastAPI exception handler returning generic JSON body without traceback",
    filename: "services/fastapi_edge/errors.py",
    content: `from fastapi import Request
from fastapi.responses import JSONResponse

async def unexpected_exception_handler(_request: Request, _exc: Exception) -> JSONResponse:
    return JSONResponse(status_code=500, content={"detail": "Internal server error"})`,
  },
  {
    id: "fastapi-safe-export",
    category: "fastapi",
    description: "FastAPI helper invoking subprocess without shell=True using argument array",
    filename: "services/fastapi_edge/tools/archive.py",
    content: `import subprocess
from pathlib import Path

def list_archive_entries(bundle_path: Path) -> str:
    resolved = bundle_path.resolve()
    completed = subprocess.run(
        ["unzip", "-Z1", str(resolved)],
        check=True,
        capture_output=True,
        text=True,
        shell=False,
    )
    return completed.stdout`,
  },

  // ── Plain TypeScript (7 snippets) ───────────────────────────────────────────
  {
    id: "ts-strong-crypto",
    category: "typescript",
    description: "TypeScript module using SHA-256, AES-256-GCM, randomBytes, and timingSafeEqual",
    filename: "packages/shared/src/crypto-utils.ts",
    content: `import crypto from "node:crypto";

export function sha256Hex(input: string): string {
  return crypto.createHash("sha256").update(input, "utf8").digest("hex");
}

export function generateNonceHex(byteLength = 32): string {
  return crypto.randomBytes(byteLength).toString("hex");
}

export function constantTimeMatch(expected: string, actual: string): boolean {
  const left = Buffer.from(expected, "utf8");
  const right = Buffer.from(actual, "utf8");
  if (left.length !== right.length) return false;
  return crypto.timingSafeEqual(left, right);
}`,
  },
  {
    id: "ts-safe-regex",
    category: "typescript",
    description: "TypeScript linear-time regex validators without catastrophic backtracking",
    filename: "packages/shared/src/validators.ts",
    content: `const SLUG_REGEX = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const SEMVER_REGEX = /^v?\\d{1,5}\\.\\d{1,5}\\.\\d{1,5}$/;

export function isValidSlug(value: string): boolean {
  return SLUG_REGEX.test(value);
}

export function isValidSemver(value: string): boolean {
  return SEMVER_REGEX.test(value);
}`,
  },
  {
    id: "ts-safe-dom",
    category: "typescript",
    description: "TypeScript DOM helper escaping text via textContent instead of innerHTML",
    filename: "packages/web/src/dom-helper.ts",
    content: `export function renderBannerText(container: HTMLElement, message: string): void {
  const paragraph = document.createElement("p");
  paragraph.className = "banner-message";
  paragraph.textContent = message;
  container.replaceChildren(paragraph);
}`,
  },
  {
    id: "ts-env-config",
    category: "typescript",
    description: "TypeScript runtime config loader reading secrets from process.env",
    filename: "packages/shared/src/config.ts",
    content: `export interface RuntimeSettings {
  apiBaseUrl: string;
  webhookTimeoutMs: number;
  hasApiKey: boolean;
}

export function loadRuntimeSettings(env: NodeJS.ProcessEnv = process.env): RuntimeSettings {
  const apiBaseUrl = env.API_BASE_URL ?? "https://api.example.com";
  const webhookTimeoutMs = Number(env.WEBHOOK_TIMEOUT_MS ?? 5000);
  return {
    apiBaseUrl,
    webhookTimeoutMs: Number.isFinite(webhookTimeoutMs) ? webhookTimeoutMs : 5000,
    hasApiKey: Boolean(env.SERVICE_API_KEY),
  };
}`,
  },
  {
    id: "ts-safe-lookup",
    category: "typescript",
    description: "TypeScript Map-backed index preventing prototype pollution",
    filename: "packages/shared/src/index-map.ts",
    content: `export function buildScoreIndex(entries: ReadonlyArray<[string, number]>): Map<string, number> {
  const index = new Map<string, number>();
  for (const [key, score] of entries) {
    if (key === "__proto__" || key === "constructor" || key === "prototype") {
      continue;
    }
    index.set(key, score);
  }
  return index;
}`,
  },
  {
    id: "ts-safe-execfile",
    category: "typescript",
    description:
      "TypeScript child process helper calling execFile with static binary and args array",
    filename: "packages/shared/src/git-info.ts",
    content: `import { execFile } from "node:child_process";
import { promisify } from "node:util";

const execFileAsync = promisify(execFile);

export async function getCurrentHeadSha(cwd: string): Promise<string> {
  const { stdout } = await execFileAsync("git", ["rev-parse", "HEAD"], { cwd });
  return stdout.trim();
}`,
  },
  {
    id: "ts-jwt-signer",
    category: "typescript",
    description: "TypeScript JWT signer using env secret and bounded 15-minute expiry",
    filename: "packages/shared/src/token-service.ts",
    content: `import jwt from "jsonwebtoken";

export function issueShortLivedToken(subject: string): string {
  const secret = process.env.AUTH_TOKEN_SECRET;
  if (!secret) {
    throw new Error("AUTH_TOKEN_SECRET is required");
  }
  return jwt.sign({ sub: subject }, secret, {
    algorithm: "HS256",
    expiresIn: "15m",
    audience: "secureflow-dashboard",
  });
}`,
  },

  // ── Manifest, Workflow & IaC configs (3 snippets) ───────────────────────────
  {
    id: "config-package-json",
    category: "config",
    description: "Clean package.json referencing permissive well-known npm packages",
    filename: "examples/safe-app/package.json",
    content: `{
  "name": "safe-example-service",
  "version": "1.0.0",
  "private": true,
  "license": "MIT",
  "dependencies": {
    "axios": "^1.7.9",
    "dotenv": "^16.4.7",
    "express": "^4.21.2"
  }
}`,
  },
  {
    id: "config-github-workflow",
    category: "config",
    description: "Least-privilege GitHub Actions workflow using SHA-pinned checkout action",
    filename: ".github/workflows/safe-example.yml",
    content: `name: Safe Example CI
on:
  pull_request:
    branches: [main]
permissions:
  contents: read
jobs:
  verify:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
      - name: Print build metadata
        run: echo "Running deterministic checks"`,
  },
  {
    id: "config-dockerfile",
    category: "config",
    description: "Hardened multi-stage Dockerfile running as a dedicated non-root user",
    filename: "examples/safe-app/Dockerfile",
    content: `FROM node:22.14.0-alpine3.21
RUN addgroup -S appgroup && adduser -S appuser -G appgroup
WORKDIR /app
COPY package.json ./
USER appuser
CMD ["node", "dist/index.js"]`,
  },
];

export interface CorpusException {
  snippetId: string;
  ruleId: string;
  reason: string;
}

/**
 * Any snippet + rule exception must be explicitly justified here with a reason.
 * Expected to stay empty for clean corpus snippets.
 */
export const INTENTIONAL_CORPUS_EXCEPTIONS: readonly CorpusException[] = [];

export function buildSafeCorpusFileChanges(): FileChange[] {
  return SAFE_CORPUS_SNIPPETS.map((snippet) =>
    toAddedFileChange(snippet.filename, snippet.content),
  );
}
