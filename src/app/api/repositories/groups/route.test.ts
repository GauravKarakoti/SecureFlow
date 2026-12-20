import { beforeEach, describe, expect, it, vi } from "vitest";
import { NextRequest } from "next/server";

const mocks = vi.hoisted(() => ({
  auth: vi.fn(),
  resolveUserWithOrgRole: vi.fn(),
  listRepositoryGroupsWithStats: vi.fn(),
  createRepositoryGroup: vi.fn(),
  updateRepositoryGroup: vi.fn(),
  deleteRepositoryGroup: vi.fn(),
}));

vi.mock("@/auth", () => ({ auth: mocks.auth }));
vi.mock("@/lib/auth/org-role", () => ({
  resolveUserWithOrgRole: mocks.resolveUserWithOrgRole,
}));
vi.mock("@/lib/repositories/groups", () => ({
  listRepositoryGroupsWithStats: mocks.listRepositoryGroupsWithStats,
  createRepositoryGroup: mocks.createRepositoryGroup,
  updateRepositoryGroup: mocks.updateRepositoryGroup,
  deleteRepositoryGroup: mocks.deleteRepositoryGroup,
}));

import { GET, POST } from "./route";
import { PATCH, DELETE } from "./[id]/route";

describe("/api/repositories/groups routes (#3005)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it("rejects unauthenticated requests across GET, POST, PATCH, and DELETE", async () => {
    mocks.auth.mockResolvedValue(null);

    expect((await GET()).status).toBe(401);
    expect(
      (
        await POST(
          new NextRequest("http://localhost/api/repositories/groups", {
            method: "POST",
            body: JSON.stringify({ name: "Core" }),
          }),
        )
      ).status,
    ).toBe(401);
    expect(
      (
        await PATCH(
          new NextRequest("http://localhost/api/repositories/groups/g1", {
            method: "PATCH",
            body: JSON.stringify({ addRepositoryIds: ["r1"] }),
          }),
          { params: Promise.resolve({ id: "g1" }) },
        )
      ).status,
    ).toBe(401);
    expect(
      (
        await DELETE(new NextRequest("http://localhost/api/repositories/groups/g1"), {
          params: Promise.resolve({ id: "g1" }),
        })
      ).status,
    ).toBe(401);
  });

  it("restricts creating, updating, and deleting groups to admins/owners", async () => {
    mocks.auth.mockResolvedValue({ user: { id: "viewer-1", role: "VIEWER" } });
    mocks.resolveUserWithOrgRole.mockResolvedValue({
      id: "viewer-1",
      role: "VIEWER",
      roles: ["VIEWER"],
    });
    mocks.listRepositoryGroupsWithStats.mockResolvedValueOnce({
      groups: [],
      availableRepositories: [],
    });

    // Viewer can read groups
    expect((await GET()).status).toBe(200);

    // Viewer cannot mutate groups
    expect(
      (
        await POST(
          new NextRequest("http://localhost/api/repositories/groups", {
            method: "POST",
            body: JSON.stringify({ name: "Core" }),
          }),
        )
      ).status,
    ).toBe(403);
    expect(
      (
        await PATCH(
          new NextRequest("http://localhost/api/repositories/groups/g1", {
            method: "PATCH",
            body: JSON.stringify({ addRepositoryIds: ["r1"] }),
          }),
          { params: Promise.resolve({ id: "g1" }) },
        )
      ).status,
    ).toBe(403);
    expect(
      (
        await DELETE(new NextRequest("http://localhost/api/repositories/groups/g1"), {
          params: Promise.resolve({ id: "g1" }),
        })
      ).status,
    ).toBe(403);
  });

  it("creates, updates memberships, and deletes groups for admins", async () => {
    mocks.auth.mockResolvedValue({ user: { id: "admin-1", role: "ADMIN" } });
    mocks.resolveUserWithOrgRole.mockResolvedValue({
      id: "admin-1",
      role: "ADMIN",
      roles: ["ADMIN"],
    });

    const sampleGroup = { id: "g1", name: "Checkout", openFindings: 4, repositoryIds: ["r1"] };
    mocks.createRepositoryGroup.mockResolvedValueOnce(sampleGroup);
    const postRes = await POST(
      new NextRequest("http://localhost/api/repositories/groups", {
        method: "POST",
        body: JSON.stringify({ name: "Checkout", repositoryIds: ["r1"] }),
      }),
    );
    expect(postRes.status).toBe(201);
    expect(await postRes.json()).toEqual({ ok: true, group: sampleGroup });

    const updatedGroup = { ...sampleGroup, repositoryIds: ["r1", "r2"], openFindings: 7 };
    mocks.updateRepositoryGroup.mockResolvedValueOnce(updatedGroup);
    const patchRes = await PATCH(
      new NextRequest("http://localhost/api/repositories/groups/g1", {
        method: "PATCH",
        body: JSON.stringify({ addRepositoryIds: ["r2"] }),
      }),
      { params: Promise.resolve({ id: "g1" }) },
    );
    expect(patchRes.status).toBe(200);
    expect(await patchRes.json()).toEqual({ ok: true, group: updatedGroup });

    mocks.deleteRepositoryGroup.mockResolvedValueOnce({ id: "g1", name: "Checkout" });
    const delRes = await DELETE(new NextRequest("http://localhost/api/repositories/groups/g1"), {
      params: Promise.resolve({ id: "g1" }),
    });
    expect(delRes.status).toBe(200);
  });
});
