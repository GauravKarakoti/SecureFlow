type PullRequestCoordinates = { owner: string; repo: string; pull_number: number };
type PullRequestHead = { data: { state: string; head: { sha: string } } };

export class SupersededScanError extends Error {
  constructor() {
    super("Scan superseded by a changed or closed pull request");
    this.name = "SupersededScanError";
  }
}

export async function assertCurrentPullRequestHead(
  fetchPullRequest: (coordinates: PullRequestCoordinates) => Promise<PullRequestHead>,
  coordinates: PullRequestCoordinates,
  expectedSha: string,
): Promise<void> {
  const { data } = await fetchPullRequest(coordinates);
  if (data.state !== "open" || data.head.sha !== expectedSha) {
    throw new SupersededScanError();
  }
}
