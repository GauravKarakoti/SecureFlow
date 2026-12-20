"use client";

import React, { useState } from "react";
import Link from "next/link";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import type {
  RawGroupRepositoryRow,
  RepositoryGroupSummary,
  RepositoryGroupsPayload,
} from "@/lib/repositories/groups";
import {
  ArrowDownRight,
  ArrowRight,
  ArrowUpRight,
  Check,
  FolderKanban,
  Minus,
  Plus,
  Trash2,
} from "lucide-react";

interface RepositoryGroupsPanelProps {
  initialGroupsData?: RepositoryGroupsPayload | null;
  canManageGroups?: boolean;
}

const COLOR_OPTIONS = ["#6366f1", "#8b5cf6", "#06b6d4", "#10b981", "#f59e0b", "#ef4444"];

function GroupTrendPill({
  direction,
  percent,
  delta,
}: {
  direction: RepositoryGroupSummary["trendDirection"];
  percent: number;
  delta: number;
}) {
  if (direction === "up") {
    return (
      <span className="inline-flex items-center gap-1 rounded-full bg-red-500/10 border border-red-500/20 px-2 py-0.5 text-[11px] font-mono text-red-500 dark:text-red-400">
        <ArrowUpRight className="w-3 h-3" aria-hidden="true" />+{delta} (+{percent}%)
      </span>
    );
  }
  if (direction === "down") {
    return (
      <span className="inline-flex items-center gap-1 rounded-full bg-emerald-500/10 border border-emerald-500/20 px-2 py-0.5 text-[11px] font-mono text-emerald-700 dark:text-emerald-300">
        <ArrowDownRight className="w-3 h-3" aria-hidden="true" />
        {delta} ({percent}%)
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1 rounded-full bg-white/5 border border-white/10 px-2 py-0.5 text-[11px] font-mono text-muted-foreground">
      <Minus className="w-3 h-3" aria-hidden="true" />0 (0%)
    </span>
  );
}

export function RepositoryGroupsPanel({
  initialGroupsData,
  canManageGroups = true,
}: RepositoryGroupsPanelProps) {
  const [groups, setGroups] = useState<RepositoryGroupSummary[]>(initialGroupsData?.groups ?? []);
  const availableRepos: RawGroupRepositoryRow[] = initialGroupsData?.availableRepositories ?? [];

  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [color, setColor] = useState(COLOR_OPTIONS[0]!);
  const [selectedNewRepoIds, setSelectedNewRepoIds] = useState<Set<string>>(new Set());
  const [editingGroupId, setEditingGroupId] = useState<string | null>(null);
  const [editingRepoIds, setEditingRepoIds] = useState<Set<string>>(new Set());
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const toggleNewRepo = (repoId: string) => {
    setSelectedNewRepoIds((prev) => {
      const next = new Set(prev);
      if (next.has(repoId)) next.delete(repoId);
      else next.add(repoId);
      return next;
    });
  };

  const toggleEditRepo = (repoId: string) => {
    setEditingRepoIds((prev) => {
      const next = new Set(prev);
      if (next.has(repoId)) next.delete(repoId);
      else next.add(repoId);
      return next;
    });
  };

  const handleCreateGroup = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!name.trim()) return;
    setPending(true);
    setError(null);
    try {
      const res = await fetch("/api/repositories/groups", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          name: name.trim(),
          description: description.trim() || null,
          color,
          repositoryIds: [...selectedNewRepoIds],
        }),
      });
      const json = await res.json().catch(() => null);
      if (!res.ok || !json?.group) {
        throw new Error(json?.error || `Failed to create group (${res.status})`);
      }
      setGroups((prev) =>
        [...prev, json.group as RepositoryGroupSummary].sort((a, b) =>
          a.name.localeCompare(b.name),
        ),
      );
      setName("");
      setDescription("");
      setSelectedNewRepoIds(new Set());
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to create repository group.");
    } finally {
      setPending(false);
    }
  };

  const startEditingMembers = (group: RepositoryGroupSummary) => {
    setEditingGroupId(group.id);
    setEditingRepoIds(new Set(group.repositoryIds));
    setError(null);
  };

  const handleSaveMembers = async (groupId: string) => {
    setPending(true);
    setError(null);
    try {
      const res = await fetch(`/api/repositories/groups/${encodeURIComponent(groupId)}`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ repositoryIds: [...editingRepoIds] }),
      });
      const json = await res.json().catch(() => null);
      if (!res.ok || !json?.group) {
        throw new Error(json?.error || `Failed to update group members (${res.status})`);
      }
      setGroups((prev) =>
        prev.map((g) => (g.id === groupId ? (json.group as RepositoryGroupSummary) : g)),
      );
      setEditingGroupId(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to update group memberships.");
    } finally {
      setPending(false);
    }
  };

  const handleDeleteGroup = async (groupId: string) => {
    setPending(true);
    setError(null);
    try {
      const res = await fetch(`/api/repositories/groups/${encodeURIComponent(groupId)}`, {
        method: "DELETE",
      });
      const json = await res.json().catch(() => null);
      if (!res.ok) {
        throw new Error(json?.error || `Failed to delete group (${res.status})`);
      }
      setGroups((prev) => prev.filter((g) => g.id !== groupId));
      if (editingGroupId === groupId) setEditingGroupId(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to delete repository group.");
    } finally {
      setPending(false);
    }
  };

  return (
    <Card
      id="groups"
      data-testid="repository-groups-section"
      className="border-white/10 bg-zinc-900/40 backdrop-blur-md"
    >
      <CardHeader className="space-y-2">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <FolderKanban className="w-5 h-5 text-primary" aria-hidden="true" />
            <CardTitle className="text-lg font-headline font-bold">
              Repository Groups (Team &amp; Product Risk)
            </CardTitle>
          </div>
          <Badge variant="outline" className="font-mono text-xs border-white/10">
            {groups.length} group{groups.length === 1 ? "" : "s"}
          </Badge>
        </div>
        <CardDescription className="text-xs">
          Organize repositories into team or product groups to roll up open finding totals, severity
          breakdowns, and 30-day trends across the Dashboard and Findings views.
        </CardDescription>
      </CardHeader>

      <CardContent className="space-y-6">
        {error && (
          <p className="text-xs text-red-400" role="alert">
            {error}
          </p>
        )}

        {canManageGroups && (
          <form
            onSubmit={handleCreateGroup}
            data-testid="create-repository-group-form"
            className="rounded-lg border border-white/10 bg-background/40 p-4 space-y-3"
          >
            <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
              <div>
                <label htmlFor="group-name-input" className="text-xs font-medium block mb-1">
                  Group Name
                </label>
                <Input
                  id="group-name-input"
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  placeholder="e.g. Checkout Platform"
                  aria-label="Group name"
                  required
                />
              </div>
              <div>
                <label htmlFor="group-desc-input" className="text-xs font-medium block mb-1">
                  Description (optional)
                </label>
                <Input
                  id="group-desc-input"
                  value={description}
                  onChange={(e) => setDescription(e.target.value)}
                  placeholder="Payments & checkout microservices"
                  aria-label="Group description"
                />
              </div>
              <div>
                <span className="text-xs font-medium block mb-1">Badge Color</span>
                <div className="flex items-center gap-2 h-9">
                  {COLOR_OPTIONS.map((swatch) => (
                    <button
                      key={swatch}
                      type="button"
                      onClick={() => setColor(swatch)}
                      aria-label={`Select color ${swatch}`}
                      className={`w-6 h-6 rounded-full border-2 transition-transform ${
                        color === swatch ? "border-white scale-110" : "border-transparent"
                      }`}
                      style={{ backgroundColor: swatch }}
                    />
                  ))}
                </div>
              </div>
            </div>

            {availableRepos.length > 0 && (
              <div className="space-y-1.5">
                <span className="text-xs font-medium block">Assign Repositories</span>
                <div className="flex flex-wrap gap-2">
                  {availableRepos.map((repo) => {
                    const checked = selectedNewRepoIds.has(repo.id);
                    return (
                      <button
                        key={repo.id}
                        type="button"
                        onClick={() => toggleNewRepo(repo.id)}
                        data-testid={`new-group-repo-${repo.id}`}
                        className={`inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1 text-xs font-mono transition-colors ${
                          checked
                            ? "border-primary bg-primary/15 text-primary"
                            : "border-white/10 bg-white/[0.02] text-muted-foreground hover:border-white/25"
                        }`}
                      >
                        {checked && <Check className="w-3 h-3" aria-hidden="true" />}
                        <span>{repo.fullName}</span>
                      </button>
                    );
                  })}
                </div>
              </div>
            )}

            <div className="flex justify-end">
              <Button
                type="submit"
                size="sm"
                disabled={pending || !name.trim()}
                data-testid="create-group-submit"
              >
                <Plus className="w-3.5 h-3.5 mr-1.5" aria-hidden="true" />
                Create Group
              </Button>
            </div>
          </form>
        )}

        {groups.length === 0 ? (
          <div
            data-testid="repository-groups-empty"
            className="rounded-lg border border-dashed border-white/10 p-6 text-center text-xs text-muted-foreground"
          >
            No repository groups defined yet. Create a group above to aggregate team risk metrics.
          </div>
        ) : (
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            {groups.map((group) => {
              const isEditing = editingGroupId === group.id;
              return (
                <div
                  key={group.id}
                  data-testid={`repository-group-card-${group.id}`}
                  className="rounded-lg border border-white/10 bg-background/50 p-4 space-y-3"
                >
                  <div className="flex items-start justify-between gap-2">
                    <div className="space-y-1">
                      <div className="flex items-center gap-2">
                        <span
                          className="inline-block w-2.5 h-2.5 rounded-full shrink-0"
                          style={{ backgroundColor: group.color }}
                        />
                        <h3 className="font-semibold text-sm">{group.name}</h3>
                        <Badge variant="outline" className="text-[11px] font-mono border-white/10">
                          {group.repositoryCount} repo{group.repositoryCount === 1 ? "" : "s"}
                        </Badge>
                      </div>
                      {group.description && (
                        <p className="text-xs text-muted-foreground">{group.description}</p>
                      )}
                    </div>

                    <GroupTrendPill
                      direction={group.trendDirection}
                      percent={group.trendPercent}
                      delta={group.trendDelta}
                    />
                  </div>

                  {/* Group-level totals */}
                  <div className="grid grid-cols-5 gap-2 text-center font-mono text-xs rounded-md bg-white/[0.02] border border-white/5 p-2">
                    <div>
                      <div className="text-[10px] text-muted-foreground uppercase">Open</div>
                      <div className="font-bold text-sm" data-testid={`group-open-${group.id}`}>
                        {group.openFindings}
                      </div>
                    </div>
                    <div>
                      <div className="text-[10px] text-red-400 uppercase">Crit</div>
                      <div className="font-bold text-sm">{group.severityCounts.critical}</div>
                    </div>
                    <div>
                      <div className="text-[10px] text-orange-400 uppercase">High</div>
                      <div className="font-bold text-sm">{group.severityCounts.high}</div>
                    </div>
                    <div>
                      <div className="text-[10px] text-amber-400 uppercase">Med</div>
                      <div className="font-bold text-sm">{group.severityCounts.medium}</div>
                    </div>
                    <div>
                      <div className="text-[10px] text-blue-400 uppercase">Low</div>
                      <div className="font-bold text-sm">{group.severityCounts.low}</div>
                    </div>
                  </div>

                  {/* Member repositories or membership editor */}
                  {isEditing ? (
                    <div className="space-y-2 pt-1">
                      <div className="flex flex-wrap gap-1.5">
                        {availableRepos.map((repo) => {
                          const assigned = editingRepoIds.has(repo.id);
                          return (
                            <button
                              key={repo.id}
                              type="button"
                              onClick={() => toggleEditRepo(repo.id)}
                              data-testid={`edit-group-${group.id}-repo-${repo.id}`}
                              className={`inline-flex items-center gap-1 rounded border px-2 py-0.5 text-xs font-mono ${
                                assigned
                                  ? "border-primary bg-primary/15 text-primary"
                                  : "border-white/10 text-muted-foreground"
                              }`}
                            >
                              {assigned && <Check className="w-3 h-3" aria-hidden="true" />}
                              <span>{repo.fullName}</span>
                            </button>
                          );
                        })}
                      </div>
                      <div className="flex items-center gap-2">
                        <Button
                          type="button"
                          size="sm"
                          onClick={() => handleSaveMembers(group.id)}
                          disabled={pending}
                          data-testid={`save-group-members-${group.id}`}
                        >
                          Save Members
                        </Button>
                        <Button
                          type="button"
                          size="sm"
                          variant="ghost"
                          onClick={() => setEditingGroupId(null)}
                        >
                          Cancel
                        </Button>
                      </div>
                    </div>
                  ) : (
                    <div className="flex flex-wrap gap-1.5">
                      {group.members.length === 0 ? (
                        <span className="text-xs text-muted-foreground">
                          No repositories assigned
                        </span>
                      ) : (
                        group.members.map((m) => (
                          <Badge
                            key={m.repositoryId}
                            variant="outline"
                            className="font-mono text-[11px] border-white/10"
                          >
                            {m.fullName} ({m.openFindings})
                          </Badge>
                        ))
                      )}
                    </div>
                  )}

                  {/* Footer links and admin actions */}
                  <div className="flex flex-wrap items-center justify-between gap-2 pt-2 border-t border-white/5 text-xs">
                    <div className="flex items-center gap-3 font-mono">
                      <Link
                        href={`/dashboard?group=${encodeURIComponent(group.id)}`}
                        className="text-primary hover:underline inline-flex items-center gap-1"
                        data-testid={`group-dashboard-link-${group.id}`}
                      >
                        Dashboard <ArrowRight className="w-3 h-3" aria-hidden="true" />
                      </Link>
                      <Link
                        href={`/dashboard/findings?group=${encodeURIComponent(group.id)}`}
                        className="text-primary hover:underline inline-flex items-center gap-1"
                        data-testid={`group-findings-link-${group.id}`}
                      >
                        Findings <ArrowRight className="w-3 h-3" aria-hidden="true" />
                      </Link>
                    </div>

                    {canManageGroups && !isEditing && (
                      <div className="flex items-center gap-1.5">
                        <Button
                          type="button"
                          size="sm"
                          variant="outline"
                          onClick={() => startEditingMembers(group)}
                          data-testid={`edit-members-btn-${group.id}`}
                          className="h-7 px-2 text-xs"
                        >
                          Manage Repos
                        </Button>
                        <Button
                          type="button"
                          size="sm"
                          variant="ghost"
                          onClick={() => handleDeleteGroup(group.id)}
                          disabled={pending}
                          aria-label={`Delete group ${group.name}`}
                          data-testid={`delete-group-btn-${group.id}`}
                          className="h-7 px-2 text-xs text-red-400 hover:text-red-300"
                        >
                          <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
                        </Button>
                      </div>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </CardContent>
    </Card>
  );
}
