/**
 * Synthetic GitHub `pull_request` webhook payload generator for k6 load tests (#2548).
 * Contains only fake repository/actor identifiers and zero real secrets or PII.
 */

const ALLOWED_ACTIONS = new Set(["opened", "synchronize", "reopened"]);

/**
 * Generate a synthetic RFC4122 v4 UUID for the `X-GitHub-Delivery` header.
 */
export function generateDeliveryId() {
  return "xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx".replace(/[xy]/g, (c) => {
    const r = (Math.random() * 16) | 0;
    const v = c === "x" ? r : (r & 0x3) | 0x8;
    return v.toString(16);
  });
}

/**
 * Build a stringified GitHub `pull_request` event payload.
 */
export function buildPullRequestPayload(vu, iter, options = {}) {
  const safeVu = Math.max(1, Number(vu) || 1);
  const safeIter = Math.max(0, Number(iter) || 0);
  const prNumber = safeVu * 100000 + safeIter;
  const requestedAction = String(options.action || "opened").trim();
  const action = ALLOWED_ACTIONS.has(requestedAction) ? requestedAction : "opened";

  const shaSuffix = prNumber.toString(16).padStart(8, "0").slice(-8);

  return JSON.stringify({
    action,
    number: prNumber,
    pull_request: {
      id: 1000000 + prNumber,
      number: prNumber,
      state: "open",
      title: `Load test synthetic pull request #${prNumber}`,
      body: "Synthetic payload generated for repeatable webhook throughput testing.",
      head: {
        sha: `6dcb09b5b57875f334f61aebed695e2e${shaSuffix}`,
        ref: `feat/load-test-branch-${prNumber}`,
      },
      base: {
        sha: "b52d96c9c647b0a88b56f96cfb2f3fb0a9f5c4f2",
        ref: "main",
      },
      user: {
        login: "loadtest-bot",
        id: 999001,
      },
      changed_files: 3,
    },
    repository: {
      id: 888001,
      name: "sample-repo",
      full_name: "loadtest-org/sample-repo",
      owner: {
        login: "loadtest-org",
        id: 888000,
      },
      private: false,
    },
    installation: {
      id: 777001,
    },
    sender: {
      login: "loadtest-bot",
      id: 999001,
    },
  });
}
