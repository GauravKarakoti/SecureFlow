import { describe, it, expect, vi, beforeEach } from "vitest";

let session: { user: { id?: string } } | null = { user: { id: "user-1" } };

vi.mock("@/auth", () => ({
  auth: vi.fn(async () => session),
}));

vi.mock("@/lib/github/scan-report", () => ({
  DEFAULT_PR_COMMENT_FORMAT: "detailed",
  normalizePrCommentFormat: (val: unknown) => (val === "compact" ? "compact" : "detailed"),
}));

const mockRepoFindMany = vi.hoisted(() => vi.fn());
const mockRepoFindFirst = vi.hoisted(() => vi.fn());
const mockRepoUpdate = vi.hoisted(() => vi.fn());
const mockAuditLogCreate = vi.hoisted(() => vi.fn());
const mockRevalidatePath = vi.hoisted(() => vi.fn());
const mockInstallationSettingsFindUnique = vi.hoisted(() => vi.fn().mockResolvedValue(null));

vi.mock("@/lib/prisma", () => ({
  default: {
    repository: {
      findMany: mockRepoFindMany,
      findFirst: mockRepoFindFirst,
      update: mockRepoUpdate,
    },
    auditLog: {
      create: mockAuditLogCreate,
    },
    installationSettings: {
      findUnique: mockInstallationSettingsFindUnique,
    },
  },
}));

vi.mock("next/cache", () => ({
  revalidatePath: mockRevalidatePath,
}));

import { getUserRepositoriesWithBadgeStatus, updateRepositoryStatusLabels } from "./settings";

describe("PR Status Labels repository actions (#2727)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    session = { user: { id: "user-1" } };
  });

  it("defaults statusLabelsEnabled to false when returning user repositories", async () => {
    mockRepoFindMany.mockResolvedValueOnce([
      {
        id: "repo-1",
        fullName: "acme/api",
        owner: "acme",
        publicBadgeEnabled: false,
        codeScanningEnabled: false,
        statusLabelsEnabled: undefined,
        pullRequests: [],
      },
    ]);

    const repos = await getUserRepositoriesWithBadgeStatus();
    expect(repos).toHaveLength(1);
    expect(repos[0].statusLabelsEnabled).toBe(false);
  });

  it("rejects unauthenticated callers", async () => {
    session = null;
    await expect(updateRepositoryStatusLabels("repo-1", true)).rejects.toThrow("Unauthorized");
  });

  it("returns error when repository is missing or not owned by caller", async () => {
    mockRepoFindFirst.mockResolvedValueOnce(null);
    const res = await updateRepositoryStatusLabels("repo-missing", true);
    expect(res).toEqual({ success: false, error: "Repository not found or unauthorized" });
    expect(mockRepoUpdate).not.toHaveBeenCalled();
  });

  it("persists statusLabelsEnabled, writes audit log, and revalidates settings", async () => {
    mockRepoFindFirst.mockResolvedValueOnce({ id: "repo-1", fullName: "acme/api" });
    mockRepoUpdate.mockResolvedValueOnce({ id: "repo-1", statusLabelsEnabled: true });

    const res = await updateRepositoryStatusLabels("repo-1", true);

    expect(res).toEqual({ success: true, statusLabelsEnabled: true });
    expect(mockRepoUpdate).toHaveBeenCalledWith({
      where: { id: "repo-1" },
      data: { statusLabelsEnabled: true },
    });
    expect(mockAuditLogCreate).toHaveBeenCalled();
    expect(mockRevalidatePath).toHaveBeenCalledWith("/dashboard/settings");
  });
});
