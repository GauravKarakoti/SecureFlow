"use client";

import { useMemo, useState } from "react";
import { usePathname, useRouter, useSearchParams } from "next/navigation";
import { Search, X } from "lucide-react";
import { Input } from "@/components/ui/input";
import { Button } from "@/components/ui/button";
import { PolicyCard } from "./policy-card";
import {
  POLICY_CATEGORIES,
  filterPolicies,
  normalizePolicyCategory,
  resolvePolicyCategory,
  type PolicyCategoryId,
} from "@/lib/policies/categories";

export interface PolicyCatalogItem {
  id: string;
  name: string;
  description: string;
  isActive: boolean;
  severity: string;
  defaultSeverity?: string;
  severityOverride?: string | null;
  action: string;
  enforcementMode?: "ENFORCE" | "SHADOW";
  rules: unknown;
  category?: string | null;
  helpUrl?: string | null;
  guidance?: string | null;
  isBuiltIn: boolean;
}

export interface PolicyCatalogProps {
  policies: readonly PolicyCatalogItem[];
  canToggle: boolean;
  canEdit: boolean;
  noTemplatesMessage: string;
  initialQuery?: string;
  initialCategory?: string;
  toggleAction: (...args: never[]) => Promise<unknown>;
  deleteAction: (...args: never[]) => Promise<unknown>;
  overrideSeverityAction: (...args: never[]) => Promise<unknown>;
  resetSeverityAction: (...args: never[]) => Promise<unknown>;
  setEnforcementModeAction?: (...args: never[]) => Promise<unknown>;
}

export function PolicyCatalog({
  policies,
  canToggle,
  canEdit,
  noTemplatesMessage,
  initialQuery = "",
  initialCategory = "all",
  toggleAction,
  deleteAction,
  overrideSeverityAction,
  resetSeverityAction,
  setEnforcementModeAction,
}: PolicyCatalogProps) {
  const router = useRouter();
  const pathname = usePathname?.() ?? "/dashboard/policies";
  const searchParams = useSearchParams?.() ?? null;

  const urlQueryParam = searchParams?.get("q") ?? initialQuery;
  const urlCategoryParam = normalizePolicyCategory(
    searchParams?.get("category") ?? initialCategory,
  );

  const [query, setQuery] = useState<string>(urlQueryParam);
  const [selectedCategory, setSelectedCategory] = useState<PolicyCategoryId>(urlCategoryParam);

  const syncUrlParams = (nextQuery: string, nextCategory: PolicyCategoryId) => {
    if (typeof router?.replace !== "function") return;
    const params = new URLSearchParams(searchParams?.toString() ?? "");
    const trimmed = nextQuery.trim();
    if (trimmed) {
      params.set("q", trimmed);
    } else {
      params.delete("q");
    }

    if (nextCategory && nextCategory !== "all") {
      params.set("category", nextCategory);
    } else {
      params.delete("category");
    }

    const qs = params.toString();
    const nextHref = qs ? `${pathname}?${qs}` : pathname;
    router.replace(nextHref, { scroll: false });
  };

  const handleQueryChange = (value: string) => {
    setQuery(value);
    syncUrlParams(value, selectedCategory);
  };

  const handleCategoryChange = (categoryId: PolicyCategoryId) => {
    setSelectedCategory(categoryId);
    syncUrlParams(query, categoryId);
  };

  const handleClearFilters = () => {
    setQuery("");
    setSelectedCategory("all");
    syncUrlParams("", "all");
  };

  const categoryCounts = useMemo(() => {
    const counts: Record<PolicyCategoryId, number> = {
      all: policies.length,
      secrets: 0,
      injection: 0,
      config: 0,
      auth: 0,
      dependencies: 0,
      web3: 0,
    };

    for (const policy of policies) {
      const cat = resolvePolicyCategory(policy);
      counts[cat] = (counts[cat] ?? 0) + 1;
    }
    return counts;
  }, [policies]);

  const filteredPolicies = useMemo(
    () => filterPolicies(policies, { query, category: selectedCategory }),
    [policies, query, selectedCategory],
  );

  const hasActiveFilters = query.trim().length > 0 || selectedCategory !== "all";

  if (policies.length === 0) {
    return (
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-6">
        <div className="col-span-full text-center text-muted-foreground p-8 border border-dashed border-white/10 rounded-xl">
          {noTemplatesMessage}
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-4">
      <div className="flex flex-col gap-3 rounded-xl border border-border/60 bg-card/40 p-4">
        <div className="flex flex-col sm:flex-row items-stretch sm:items-center justify-between gap-3">
          <div className="relative flex-1 max-w-md">
            <Search
              className="w-4 h-4 text-muted-foreground absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none"
              aria-hidden="true"
            />
            <Input
              type="search"
              value={query}
              onChange={(e) => handleQueryChange(e.target.value)}
              placeholder="Search policies by name or description..."
              aria-label="Search policies"
              data-testid="policy-search-input"
              className="pl-9 pr-8"
            />
            {query.length > 0 && (
              <button
                type="button"
                onClick={() => handleQueryChange("")}
                aria-label="Clear search"
                data-testid="policy-search-clear"
                className="absolute right-2.5 top-1/2 -translate-y-1/2 text-muted-foreground hover:text-foreground"
              >
                <X className="w-3.5 h-3.5" aria-hidden="true" />
              </button>
            )}
          </div>

          <div className="flex items-center gap-3 text-xs text-muted-foreground">
            <span data-testid="policy-results-count">
              Showing {filteredPolicies.length} of {policies.length} policies
            </span>
            {hasActiveFilters && (
              <Button
                type="button"
                variant="ghost"
                size="sm"
                onClick={handleClearFilters}
                data-testid="policy-clear-filters"
                className="h-7 px-2 text-xs"
              >
                Clear filters
              </Button>
            )}
          </div>
        </div>

        <div
          className="flex flex-wrap items-center gap-2"
          role="group"
          aria-label="Policy categories"
        >
          {POLICY_CATEGORIES.map((cat) => {
            const count = categoryCounts[cat.id];
            if (cat.id !== "all" && count === 0 && selectedCategory !== cat.id) {
              return null;
            }
            const isSelected = selectedCategory === cat.id;
            return (
              <Button
                key={cat.id}
                type="button"
                variant={isSelected ? "default" : "outline"}
                size="sm"
                onClick={() => handleCategoryChange(cat.id)}
                aria-pressed={isSelected}
                data-testid={`policy-category-chip-${cat.id}`}
                className="h-7 rounded-full px-3 text-xs gap-1.5"
              >
                <span>{cat.label}</span>
                <span className="opacity-70 text-[11px]">{count}</span>
              </Button>
            );
          })}
        </div>
      </div>

      {filteredPolicies.length === 0 ? (
        <div
          data-testid="policy-filter-empty-state"
          className="text-center text-muted-foreground p-8 border border-dashed border-border/60 rounded-xl space-y-3"
        >
          <p className="text-sm font-medium text-foreground">No matching security policies found</p>
          <p className="text-xs">
            No built-in or custom policies match{" "}
            {query.trim() ? `"${query.trim()}"` : "your filter"}
            {selectedCategory !== "all"
              ? ` in ${POLICY_CATEGORIES.find((c) => c.id === selectedCategory)?.label ?? selectedCategory}`
              : ""}
            .
          </p>
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={handleClearFilters}
            data-testid="policy-empty-reset"
          >
            Clear filters
          </Button>
        </div>
      ) : (
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-6">
          {filteredPolicies.map((policy) => {
            const rulesMeta = policy.rules as
              unknown[] | { conditions?: unknown[] } | null | undefined;
            const conditions = Array.isArray(rulesMeta) ? rulesMeta : (rulesMeta?.conditions ?? []);

            return (
              <PolicyCard
                key={policy.id}
                id={policy.id}
                title={policy.name}
                description={policy.description}
                isActive={policy.isActive}
                severity={policy.severity}
                defaultSeverity={policy.defaultSeverity}
                severityOverride={policy.severityOverride}
                action={policy.action}
                enforcementMode={policy.enforcementMode}
                rules={conditions}
                helpUrl={policy.helpUrl}
                guidance={policy.guidance}
                canToggle={canToggle}
                canEdit={canEdit}
                isBuiltIn={policy.isBuiltIn}
                toggleAction={toggleAction}
                deleteAction={deleteAction}
                overrideSeverityAction={overrideSeverityAction}
                resetSeverityAction={resetSeverityAction}
                setEnforcementModeAction={setEnforcementModeAction}
              />
            );
          })}
        </div>
      )}
    </div>
  );
}
