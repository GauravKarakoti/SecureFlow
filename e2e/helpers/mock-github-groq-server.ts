import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";

export interface RecordedCommentRequest {
  owner: string;
  repo: string;
  issueNumber?: number;
  commentId?: number;
  body: string;
}

export interface RecordedCheckRunRequest {
  owner: string;
  repo: string;
  checkRunId?: number;
  name: string;
  head_sha: string;
  status: string;
  conclusion?: string;
  output?: {
    title?: string;
    summary?: string;
    annotations?: unknown[];
  };
}

export interface RecordedReviewRequest {
  owner: string;
  repo: string;
  pullNumber: number;
  body?: string;
  comments?: unknown[];
}

export interface RecordedGroqRequest {
  path: string;
  model?: string;
  messages: Array<{ role: string; content: string }>;
}

export interface MockUpstreamOptions {
  port?: number;
  host?: string;
  prFiles?: Array<{
    sha: string;
    filename: string;
    status: string;
    additions: number;
    deletions: number;
    changes: number;
    patch: string;
  }>;
  mockScannerFindings?: Array<{
    reasoning: string;
    type: string;
    severity: string;
    confidence: string;
    confidenceReason: string;
    description: string;
    fileLocation: string;
    codeSnippet: string;
    lineStart: number;
    lineEnd: number;
  }>;
}

export interface MockUpstreamHandle {
  url: string;
  port: number;
  commentCreates: RecordedCommentRequest[];
  commentUpdates: RecordedCommentRequest[];
  checkRunCreates: RecordedCheckRunRequest[];
  checkRunUpdates: RecordedCheckRunRequest[];
  reviewCreates: RecordedReviewRequest[];
  groqScanRequests: RecordedGroqRequest[];
  groqExplanationRequests: RecordedGroqRequest[];
  unhandledRequests: Array<{ method: string; url: string }>;
  getCommentsForPr: (prNumber: number) => Array<{ id: number; node_id: string; body: string }>;
  reset: () => void;
  stop: () => Promise<void>;
}

const DEFAULT_PR_FILES = [
  {
    sha: "e2e-file-blob-sha-001",
    filename: "src/vulnerable-e2e.ts",
    status: "added",
    additions: 5,
    deletions: 0,
    changes: 5,
    patch: [
      "@@ -0,0 +1,5 @@",
      "+export async function runUnsafeQuery(db: { query: (sql: string) => Promise<unknown> }, userId: string) {",
      '+  const jwtSecret = "hardcoded-signing-key-e2e-test";',
      '+  const sql = "SELECT * FROM accounts WHERE id = " + userId;',
      "+  return { sql, jwtSecret, result: await db.query(sql) };",
      "+}",
    ].join("\n"),
  },
];

const DEFAULT_MOCK_SCANNER_FINDINGS = [
  {
    reasoning:
      "Line 2 defines a hardcoded JWT signing key literal and Line 3 concatenates user-controlled input directly into a SQL statement.",
    type: "Vulnerability",
    severity: "CRITICAL",
    confidence: "HIGH",
    confidenceReason: "Direct string concatenation in SQL query on added line.",
    description: "SQL injection via unsanitized string concatenation in database query.",
    fileLocation: "src/vulnerable-e2e.ts",
    codeSnippet: 'const sql = "SELECT * FROM accounts WHERE id = " + userId;',
    lineStart: 3,
    lineEnd: 3,
  },
];

async function readJsonBody(req: IncomingMessage): Promise<Record<string, unknown>> {
  const chunks: Buffer[] = [];
  for await (const chunk of req) {
    chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
  }
  const raw = Buffer.concat(chunks).toString("utf8").trim();
  if (!raw) return {};
  try {
    return JSON.parse(raw) as Record<string, unknown>;
  } catch {
    return { raw };
  }
}

function sendJson(res: ServerResponse, statusCode: number, payload: unknown): void {
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    "content-type": "application/json",
    "content-length": Buffer.byteLength(body).toString(),
  });
  res.end(body);
}

/**
 * Starts a deterministic HTTP mock server standing in for both GitHub's REST API
 * (`GITHUB_API_URL`) and Groq/OpenAI-compatible LLM endpoints (`GROQ_BASE_URL`, `LOCAL_AI_URL`).
 */
export async function startMockGitHubAndGroqServer(
  options: MockUpstreamOptions = {},
): Promise<MockUpstreamHandle> {
  const host = options.host ?? "127.0.0.1";
  const requestedPort = options.port ?? Number(process.env.MOCK_UPSTREAM_PORT || 4199);
  const prFiles = options.prFiles ?? DEFAULT_PR_FILES;
  const mockFindings = options.mockScannerFindings ?? DEFAULT_MOCK_SCANNER_FINDINGS;

  let nextCommentId = 1001;
  let nextCheckRunId = 9001;
  let nextReviewId = 7001;

  const prCommentStore = new Map<number, Array<{ id: number; node_id: string; body: string }>>();
  const commentCreates: RecordedCommentRequest[] = [];
  const commentUpdates: RecordedCommentRequest[] = [];
  const checkRunCreates: RecordedCheckRunRequest[] = [];
  const checkRunUpdates: RecordedCheckRunRequest[] = [];
  const reviewCreates: RecordedReviewRequest[] = [];
  const groqScanRequests: RecordedGroqRequest[] = [];
  const groqExplanationRequests: RecordedGroqRequest[] = [];
  const unhandledRequests: Array<{ method: string; url: string }> = [];

  const server: Server = createServer(async (req, res) => {
    const method = (req.method || "GET").toUpperCase();
    const rawUrl = req.url || "/";
    const parsedUrl = new URL(rawUrl, `http://${host}`);
    const pathname = parsedUrl.pathname;

    // 1. Groq & Genkit OpenAI-compatible completions endpoint
    if (
      method === "POST" &&
      (pathname === "/openai/v1/chat/completions" || pathname === "/v1/chat/completions")
    ) {
      const body = await readJsonBody(req);
      const messages = Array.isArray(body.messages)
        ? (body.messages as Array<{ role: string; content: string }>)
        : [];
      const joinedContent = messages.map((m) => String(m?.content ?? "")).join("\n");
      const recorded: RecordedGroqRequest = {
        path: pathname,
        model: typeof body.model === "string" ? body.model : undefined,
        messages,
      };

      let assistantContent: string;
      if (
        joinedContent.includes("remediationSuggestions") ||
        joinedContent.includes("Finding Type:")
      ) {
        groqExplanationRequests.push(recorded);
        assistantContent = JSON.stringify({
          explanation:
            "User-supplied input is concatenated directly into a raw SQL query, allowing arbitrary SQL injection.",
          remediationSuggestions:
            "Use parameterized queries or prepared statements instead of string concatenation.",
        });
      } else {
        groqScanRequests.push(recorded);
        assistantContent = JSON.stringify({
          findings: mockFindings,
        });
      }

      return sendJson(res, 200, {
        id: `chatcmpl-e2e-${Date.now()}`,
        object: "chat.completion",
        created: Math.floor(Date.now() / 1000),
        model: typeof body.model === "string" ? body.model : "e2e-mock-model",
        choices: [
          {
            index: 0,
            message: {
              role: "assistant",
              content: assistantContent,
            },
            finish_reason: "stop",
          },
        ],
        usage: {
          prompt_tokens: 120,
          completion_tokens: 45,
          total_tokens: 165,
        },
      });
    }

    // 2. GitHub App installation access token exchange
    const tokenMatch = pathname.match(/^\/app\/installations\/([^/]+)\/access_tokens$/);
    if (method === "POST" && tokenMatch) {
      await readJsonBody(req);
      return sendJson(res, 201, {
        token: `ghs_mock_installation_${tokenMatch[1]}`,
        expires_at: "2099-01-01T00:00:00Z",
        permissions: {
          checks: "write",
          pull_requests: "write",
          issues: "write",
          contents: "read",
          security_events: "write",
        },
      });
    }

    // 3. GitHub PR files list
    const filesMatch = pathname.match(/^\/repos\/([^/]+)\/([^/]+)\/pulls\/(\d+)\/files$/);
    if (method === "GET" && filesMatch) {
      const page = Number(parsedUrl.searchParams.get("page") ?? "1");
      return sendJson(res, 200, page > 1 ? [] : prFiles);
    }

    // 4. GitHub repository contents lookup (.secureflow.json, .secureflowignore, CODEOWNERS, etc.)
    const contentsMatch = pathname.match(/^\/repos\/([^/]+)\/([^/]+)\/contents\/.+$/);
    if (method === "GET" && contentsMatch) {
      return sendJson(res, 404, {
        message: "Not Found",
        documentation_url: "https://docs.github.com/rest",
      });
    }

    // 5. List PR issue comments
    const listCommentsMatch = pathname.match(
      /^\/repos\/([^/]+)\/([^/]+)\/issues\/(\d+)\/comments$/,
    );
    if (method === "GET" && listCommentsMatch) {
      const prNum = Number(listCommentsMatch[3]);
      return sendJson(res, 200, prCommentStore.get(prNum) ?? []);
    }

    // 6. Create PR issue comment
    if (method === "POST" && listCommentsMatch) {
      const [, owner, repo, prStr] = listCommentsMatch;
      const issueNumber = Number(prStr);
      const body = await readJsonBody(req);
      const commentBody = String(body.body ?? "");
      const id = nextCommentId++;
      const commentObj = {
        id,
        node_id: `IC_mock_${id}`,
        body: commentBody,
      };
      const existing = prCommentStore.get(issueNumber) ?? [];
      existing.push(commentObj);
      prCommentStore.set(issueNumber, existing);
      commentCreates.push({ owner, repo, issueNumber, body: commentBody });
      return sendJson(res, 201, commentObj);
    }

    // 7. Update PR issue comment in-place
    const singleCommentMatch = pathname.match(
      /^\/repos\/([^/]+)\/([^/]+)\/issues\/comments\/(\d+)$/,
    );
    if (method === "PATCH" && singleCommentMatch) {
      const [, owner, repo, commentIdStr] = singleCommentMatch;
      const commentId = Number(commentIdStr);
      const body = await readJsonBody(req);
      const commentBody = String(body.body ?? "");
      for (const comments of prCommentStore.values()) {
        const found = comments.find((c) => c.id === commentId);
        if (found) found.body = commentBody;
      }
      commentUpdates.push({ owner, repo, commentId, body: commentBody });
      return sendJson(res, 200, {
        id: commentId,
        node_id: `IC_mock_${commentId}`,
        body: commentBody,
      });
    }

    // 8. Delete PR issue comment
    if (method === "DELETE" && singleCommentMatch) {
      const commentId = Number(singleCommentMatch[3]);
      for (const [prNum, comments] of prCommentStore.entries()) {
        prCommentStore.set(
          prNum,
          comments.filter((c) => c.id !== commentId),
        );
      }
      res.writeHead(204);
      res.end();
      return;
    }

    // 9. Create Check Run
    const checkRunCreateMatch = pathname.match(/^\/repos\/([^/]+)\/([^/]+)\/check-runs$/);
    if (method === "POST" && checkRunCreateMatch) {
      const [, owner, repo] = checkRunCreateMatch;
      const body = await readJsonBody(req);
      const id = nextCheckRunId++;
      const record: RecordedCheckRunRequest = {
        owner,
        repo,
        checkRunId: id,
        name: String(body.name ?? ""),
        head_sha: String(body.head_sha ?? ""),
        status: String(body.status ?? ""),
        conclusion: typeof body.conclusion === "string" ? body.conclusion : undefined,
        output: body.output as RecordedCheckRunRequest["output"],
      };
      checkRunCreates.push(record);
      return sendJson(res, 201, {
        id,
        name: record.name,
        head_sha: record.head_sha,
        status: record.status,
        conclusion: record.conclusion,
        output: record.output,
      });
    }

    // 10. Update Check Run
    const checkRunUpdateMatch = pathname.match(/^\/repos\/([^/]+)\/([^/]+)\/check-runs\/(\d+)$/);
    if (method === "PATCH" && checkRunUpdateMatch) {
      const [, owner, repo, idStr] = checkRunUpdateMatch;
      const body = await readJsonBody(req);
      const record: RecordedCheckRunRequest = {
        owner,
        repo,
        checkRunId: Number(idStr),
        name: String(body.name ?? ""),
        head_sha: String(body.head_sha ?? ""),
        status: String(body.status ?? ""),
        conclusion: typeof body.conclusion === "string" ? body.conclusion : undefined,
        output: body.output as RecordedCheckRunRequest["output"],
      };
      checkRunUpdates.push(record);
      return sendJson(res, 200, {
        id: record.checkRunId,
        name: record.name,
        status: record.status,
        conclusion: record.conclusion,
      });
    }

    // 11. Pull request inline review
    const prReviewMatch = pathname.match(/^\/repos\/([^/]+)\/([^/]+)\/pulls\/(\d+)\/reviews$/);
    if (method === "POST" && prReviewMatch) {
      const [, owner, repo, prStr] = prReviewMatch;
      const body = await readJsonBody(req);
      const id = nextReviewId++;
      reviewCreates.push({
        owner,
        repo,
        pullNumber: Number(prStr),
        body: typeof body.body === "string" ? body.body : undefined,
        comments: Array.isArray(body.comments) ? body.comments : undefined,
      });
      return sendJson(res, 200, { id });
    }

    // 12. Code Scanning SARIF upload
    const sarifMatch = pathname.match(/^\/repos\/([^/]+)\/([^/]+)\/code-scanning\/sarifs$/);
    if (method === "POST" && sarifMatch) {
      await readJsonBody(req);
      return sendJson(res, 202, { id: "sarif-e2e-001" });
    }

    unhandledRequests.push({ method, url: rawUrl });
    return sendJson(res, 404, { message: `Unhandled mock endpoint: ${method} ${pathname}` });
  });

  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(requestedPort, host, () => resolve());
  });

  const addr = server.address();
  const actualPort = typeof addr === "object" && addr ? addr.port : requestedPort;

  return {
    url: `http://${host}:${actualPort}`,
    port: actualPort,
    commentCreates,
    commentUpdates,
    checkRunCreates,
    checkRunUpdates,
    reviewCreates,
    groqScanRequests,
    groqExplanationRequests,
    unhandledRequests,
    getCommentsForPr: (prNumber: number) => prCommentStore.get(prNumber) ?? [],
    reset: () => {
      prCommentStore.clear();
      commentCreates.length = 0;
      commentUpdates.length = 0;
      checkRunCreates.length = 0;
      checkRunUpdates.length = 0;
      reviewCreates.length = 0;
      groqScanRequests.length = 0;
      groqExplanationRequests.length = 0;
      unhandledRequests.length = 0;
    },
    stop: async () => {
      await new Promise<void>((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
      });
    },
  };
}
