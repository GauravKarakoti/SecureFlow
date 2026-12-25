import { describe, it, expect } from "vitest";
import { SUPPRESSED_STATUSES } from "@/lib/triage/queries";
import { STORED_SEVERITIES } from "@/lib/severity";
import {
  typesMatchingSearch,
  DEFAULT_PAGE_SIZE,
  DEFAULT_SORT,
  DISMISSED_STATUSES,
  FINDING_SORTS,
  FINDING_STATUSES,
  MAX_PAGE_SIZE,
  buildFindingsOrderBy,
  buildFindingsWhere,
  buildFindingsWhereContext,
  buildMyFindingsQuery,
  clampPage,
  clampPageSize,
  fromSearchParams,
  hasActiveFilters,
  normalizeFindingsQuery,
  normalizeSearch,
  parseDateParam,
  parseListParam,
  parseSeverityFilter,
  parseCategoryFilter,
  parseConfidenceFilter,
  parseSort,
  parseStatusFilter,
  parseTypeFilter,
  planSeverityPage,
  requiresSeverityPlan,
  resolvePage,
  toSearchParams,
  totalPagesFor,
} from "./query";

const CONTEXT = {
  userId: "user-1",
  dismissedFingerprints: ["fp-dismissed-a", "fp-dismissed-b"],
  fingerprintsByStatus: {
    RESOLVED: ["fp-resolved"],
    FALSE_POSITIVE: ["fp-dismissed-a"],
    IGNORED: ["fp-dismissed-b"],
  },
};

describe("clampPage", () => {
  it("floors at 1", () => {
    // ?page=0 produces skip: -pageSize, which Prisma rejects at runtime.
    expect(clampPage(0)).toBe(1);
    expect(clampPage(-5)).toBe(1);
  });

  it("falls back to 1 for values that are not numbers", () => {
    // NaN would make `skip` NaN and silently return nothing at all.
    expect(clampPage("not-a-number")).toBe(1);
    expect(clampPage(undefined)).toBe(1);
    expect(clampPage(Number.NaN)).toBe(1);
    expect(clampPage(Number.POSITIVE_INFINITY)).toBe(1);
  });

  it("truncates fractional pages", () => {
    expect(clampPage(3.9)).toBe(3);
  });

  it("accepts a numeric string, as searchParams always supplies", () => {
    expect(clampPage("4")).toBe(4);
  });
});

describe("clampPageSize", () => {
  it("caps at MAX_PAGE_SIZE so a hand-edited URL cannot pull the whole table", () => {
    expect(clampPageSize(100000)).toBe(MAX_PAGE_SIZE);
  });

  it("floors at 1", () => {
    expect(clampPageSize(0)).toBe(1);
    expect(clampPageSize(-20)).toBe(1);
  });

  it("defaults when unparseable", () => {
    expect(clampPageSize("abc")).toBe(DEFAULT_PAGE_SIZE);
    expect(clampPageSize(undefined)).toBe(DEFAULT_PAGE_SIZE);
  });
});

describe("parseListParam", () => {
  it("reads a bare string, which is how a single value arrives", () => {
    expect(parseListParam("CRITICAL")).toEqual(["CRITICAL"]);
  });

  it("reads a repeated param", () => {
    expect(parseListParam(["CRITICAL", "HIGH"])).toEqual(["CRITICAL", "HIGH"]);
  });

  it("also accepts the comma-separated form people type by hand", () => {
    expect(parseListParam("CRITICAL,HIGH")).toEqual(["CRITICAL", "HIGH"]);
  });

  it("trims, drops blanks and de-duplicates", () => {
    expect(parseListParam([" CRITICAL ", "", "CRITICAL", "  "])).toEqual(["CRITICAL"]);
  });

  it("returns an empty list for absent input", () => {
    expect(parseListParam(undefined)).toEqual([]);
    expect(parseListParam(null)).toEqual([]);
  });

  it("bounds the number of values a single filter can carry", () => {
    const many = Array.from({ length: 200 }, (_, index) => `type-${index}`);
    expect(parseListParam(many).length).toBeLessThanOrEqual(20);
  });
});

describe("parseSeverityFilter", () => {
  it("keeps only recognised severities", () => {
    expect(parseSeverityFilter(["CRITICAL", "BOGUS", "LOW"])).toEqual(["CRITICAL", "LOW"]);
  });

  it("normalises case", () => {
    expect(parseSeverityFilter(["critical", " high "])).toEqual(["CRITICAL", "HIGH"]);
  });

  it("returns canonical order regardless of input order", () => {
    expect(parseSeverityFilter(["LOW", "CRITICAL", "MEDIUM"])).toEqual([
      "CRITICAL",
      "MEDIUM",
      "LOW",
    ]);
  });
});

describe("parseStatusFilter", () => {
  it("keeps only recognised statuses", () => {
    expect(parseStatusFilter(["OPEN", "NOT_A_STATUS", "IGNORED"])).toEqual(["OPEN", "IGNORED"]);
  });

  it("de-duplicates", () => {
    expect(parseStatusFilter(["OPEN", "open"])).toEqual(["OPEN"]);
  });
});

describe("parseTypeFilter", () => {
  it("keeps only recognised finding types", () => {
    expect(parseTypeFilter(["SECRET", "BOGUS", "MISCONFIG"])).toEqual(["SECRET", "MISCONFIG"]);
  });

  it("normalises case and trims whitespace", () => {
    expect(parseTypeFilter(["secret", " vulnerability ", "misconfig"])).toEqual([
      "SECRET",
      "VULNERABILITY",
      "MISCONFIG",
    ]);
  });

  it("de-duplicates", () => {
    expect(parseTypeFilter(["SECRET", "secret"])).toEqual(["SECRET"]);
  });

  it("returns canonical order regardless of input order", () => {
    expect(parseTypeFilter(["MISCONFIG", "SECRET"])).toEqual(["SECRET", "MISCONFIG"]);
  });
});

describe("parseSort", () => {
  it.each(FINDING_SORTS)("accepts %s", (sort) => {
    expect(parseSort(sort)).toBe(sort);
  });

  it("falls back to the default for anything unrecognised", () => {
    expect(parseSort("severity; DROP TABLE")).toBe(DEFAULT_SORT);
    expect(parseSort(undefined)).toBe(DEFAULT_SORT);
    expect(parseSort(42)).toBe(DEFAULT_SORT);
  });
});

describe("parseDateParam", () => {
  it("parses valid ISO date YYYY-MM-DD", () => {
    expect(parseDateParam("2026-11-15")).toBe("2026-11-15");
    expect(parseDateParam("2026-01-01")).toBe("2026-01-01");
  });

  it("trims whitespace", () => {
    expect(parseDateParam("  2026-11-15  ")).toBe("2026-11-15");
  });

  it("returns null for non-string or empty input", () => {
    expect(parseDateParam(null)).toBeNull();
    expect(parseDateParam(undefined)).toBeNull();
    expect(parseDateParam("")).toBeNull();
    expect(parseDateParam("   ")).toBeNull();
    expect(parseDateParam(12345)).toBeNull();
  });

  it("returns null for malformed date formats", () => {
    expect(parseDateParam("15-11-2026")).toBeNull();
    expect(parseDateParam("2026/11/15")).toBeNull();
    expect(parseDateParam("2026-11")).toBeNull();
    expect(parseDateParam("not-a-date")).toBeNull();
  });

  it("returns null for invalid day or month without throwing", () => {
    expect(parseDateParam("2026-13-01")).toBeNull();
    expect(parseDateParam("2026-02-31")).toBeNull(); // February 31st does not exist
    expect(parseDateParam("2026-00-10")).toBeNull();
    expect(parseDateParam("2026-04-31")).toBeNull(); // April has 30 days
  });

  it("returns null for out-of-range years", () => {
    expect(parseDateParam("1800-01-01")).toBeNull();
    expect(parseDateParam("3000-01-01")).toBeNull();
  });
});

describe("normalizeSearch", () => {
  it("returns null for anything empty", () => {
    // An empty-string search would build three `contains: ''` clauses that
    // match every row while looking like a filter.
    expect(normalizeSearch("")).toBeNull();
    expect(normalizeSearch("   ")).toBeNull();
    expect(normalizeSearch(undefined)).toBeNull();
  });

  it("trims and bounds the term", () => {
    expect(normalizeSearch("  aws key  ")).toBe("aws key");
    expect(normalizeSearch("x".repeat(5000))!.length).toBe(200);
  });
});

describe("normalizeFindingsQuery", () => {
  it("resolves an empty query to safe defaults", () => {
    expect(normalizeFindingsQuery()).toEqual({
      page: 1,
      pageSize: DEFAULT_PAGE_SIZE,
      severity: [],
      confidence: [],
      type: [],
      status: [],
      category: [],
      repositoryId: null,
      search: null,
      sort: DEFAULT_SORT,
      from: null,
      to: null,
      expiring: null,
      assignee: null,
      tab: null,
      tag: null,
      source: null,
      pathPrefix: null,
    });
  });

  it("clamps hostile input rather than passing it to Prisma", () => {
    const normalized = normalizeFindingsQuery({
      page: -3,
      pageSize: 999999,
      severity: ["nonsense"],
      type: ["nonsense"],
      status: ["nonsense"],
      sort: "nonsense",
      search: "   ",
    });

    expect(normalized.page).toBe(1);
    expect(normalized.pageSize).toBe(MAX_PAGE_SIZE);
    expect(normalized.severity).toEqual([]);
    expect(normalized.type).toEqual([]);
    expect(normalized.status).toEqual([]);
    expect(normalized.sort).toBe(DEFAULT_SORT);
    expect(normalized.search).toBeNull();
  });

  it("treats a blank repository id as no filter", () => {
    expect(normalizeFindingsQuery({ repositoryId: "   " }).repositoryId).toBeNull();
  });

  it("normalizes cursor and limit options", () => {
    const q1 = normalizeFindingsQuery({ cursor: "  abc  ", limit: 25 });
    expect(q1.cursor).toBe("abc");
    expect(q1.limit).toBe(25);

    const q2 = normalizeFindingsQuery({ cursor: "   ", limit: null });
    expect(q2.cursor).toBeNull();
    expect(q2.limit).toBeNull();
  });

  it("is idempotent, so a normalized query can be fed straight back in", () => {
    // The page normalizes once from searchParams and hands the result to the
    // server action, which normalizes again — that must be a no-op rather than
    // a second, subtly different shape.
    const once = normalizeFindingsQuery({
      page: 2,
      pageSize: 50,
      severity: ["CRITICAL"],
      type: ["Secret"],
      status: ["OPEN"],
      repositoryId: "repo-1",
      search: "aws",
      sort: "severity",
    });

    expect(normalizeFindingsQuery(once)).toEqual(once);
  });

  it("accepts nulls, which is what an absent searchParam resolves to", () => {
    expect(
      normalizeFindingsQuery({
        page: null,
        pageSize: null,
        severity: null,
        repositoryId: null,
        search: null,
        sort: null,
      }),
    ).toEqual(normalizeFindingsQuery());
  });
});

describe("buildFindingsWhere", () => {
  it("always scopes to repositories the user owns", () => {
    const where = buildFindingsWhere(CONTEXT, normalizeFindingsQuery()) as any;
    expect(where.scanResult.pullRequest.repository.userId).toBe("user-1");
  });

  it("excludes dismissed fingerprints by default", () => {
    const where = buildFindingsWhere(CONTEXT, normalizeFindingsQuery()) as any;
    expect(where.fingerprint).toEqual({ notIn: ["fp-dismissed-a", "fp-dismissed-b"] });
  });

  it("builds the same dismissal clause for the tiles and the list", () => {
    // The two used to diverge: the tiles applied the filter, the list did not,
    // so a fully-triaged repository showed 0/0/0 above fifty dismissed rows.
    const query = normalizeFindingsQuery();
    const list = buildFindingsWhere(CONTEXT, query);
    const tiles = buildFindingsWhere(CONTEXT, query, { includeDismissed: false });
    expect(list).toEqual(tiles);
  });

  it("stops hiding dismissed rows once the user filters to a dismissed status", () => {
    const where = buildFindingsWhere(
      CONTEXT,
      normalizeFindingsQuery({ status: ["FALSE_POSITIVE"] }),
    ) as any;

    expect(where.AND).toContainEqual({ fingerprint: { in: ["fp-dismissed-a"] } });
  });

  it("keeps the tiles free of dismissed rows even then", () => {
    const where = buildFindingsWhere(
      CONTEXT,
      normalizeFindingsQuery({ status: ["FALSE_POSITIVE"] }),
      { includeDismissed: false },
    ) as any;

    expect(where.fingerprint).toEqual({ notIn: ["fp-dismissed-a", "fp-dismissed-b"] });
  });

  it('resolves OPEN to "has no triage row at all"', () => {
    const where = buildFindingsWhere(CONTEXT, normalizeFindingsQuery({ status: ["OPEN"] })) as any;

    expect(where.AND).toContainEqual({
      fingerprint: { notIn: expect.arrayContaining(["fp-resolved", "fp-dismissed-a"]) },
    });
  });

  it("unions OPEN with an explicit status", () => {
    const where = buildFindingsWhere(
      CONTEXT,
      normalizeFindingsQuery({ status: ["OPEN", "RESOLVED"] }),
    ) as any;

    const clause = where.AND.find((entry: any) => Array.isArray(entry.OR));
    expect(clause.OR).toHaveLength(2);
    expect(clause.OR[1]).toEqual({ fingerprint: { in: ["fp-resolved"] } });
  });

  it("applies severity, type and repository filters", () => {
    const where = buildFindingsWhere(
      CONTEXT,
      normalizeFindingsQuery({
        severity: ["CRITICAL"],
        type: ["Secret"],
        repositoryId: "repo-9",
      }),
    ) as any;

    expect(where.severity).toEqual({ in: ["CRITICAL"] });
    expect(where.type).toEqual({ in: ["SECRET"] });
    expect(where.scanResult.pullRequest.repository.id).toBe("repo-9");
  });

  it("searches file, explanation and remediation case-insensitively", () => {
    const where = buildFindingsWhere(CONTEXT, normalizeFindingsQuery({ search: "aws" })) as any;

    const clause = where.AND.find((entry: any) => Array.isArray(entry.OR));
    expect(clause.OR).toEqual([
      { fileLocation: { contains: "aws", mode: "insensitive" } },
      { explanation: { contains: "aws", mode: "insensitive" } },
      { remediation: { contains: "aws", mode: "insensitive" } },
    ]);
  });

  it("matches the type column with an enum `in`, never `contains`", () => {
    // `type` is the FindingType enum. Prisma rejects `contains` on an enum at
    // runtime ("Unknown argument `contains`"), which failed every search.
    const where = buildFindingsWhere(CONTEXT, normalizeFindingsQuery({ search: "secr" })) as any;

    const clause = where.AND.find((entry: any) => Array.isArray(entry.OR));
    expect(clause.OR[0]).toEqual({ type: { in: ["SECRET"] } });
    expect(JSON.stringify(clause.OR.filter((c: any) => "type" in c))).not.toContain("contains");
  });

  it("resolves a type search to the enum members whose name contains it", () => {
    expect(typesMatchingSearch("secret")).toEqual(["SECRET"]);
    expect(typesMatchingSearch("  Vuln ")).toEqual(["VULNERABILITY"]);
    expect(typesMatchingSearch("config")).toEqual(["MISCONFIG"]);
    expect(typesMatchingSearch("e")).toEqual(["SECRET", "VULNERABILITY"]);
    expect(typesMatchingSearch("aws")).toEqual([]);
    expect(typesMatchingSearch("   ")).toEqual([]);
  });

  it("keeps both the status filter and the search when they are combined", () => {
    // Both build an OR. Assigning both to `where.OR` would let the second
    // silently overwrite the first, so filtering and searching together would
    // quietly ignore the filter.
    const where = buildFindingsWhere(
      CONTEXT,
      normalizeFindingsQuery({ status: ["RESOLVED"], search: "aws" }),
    ) as any;

    expect(where.AND).toHaveLength(2);
    expect(where.AND[0]).toEqual({ fingerprint: { in: ["fp-resolved"] } });
    // File, explanation and remediation; "aws" names no finding type, so there
    // is no type clause.
    expect(where.AND[1].OR).toHaveLength(3);
  });

  it("omits the dismissal clause when the user has dismissed nothing", () => {
    const where = buildFindingsWhere(
      { userId: "user-1", dismissedFingerprints: [] },
      normalizeFindingsQuery(),
    ) as any;

    expect(where.fingerprint).toBeUndefined();
  });
});

describe("DISMISSED_STATUSES", () => {
  it("agrees with SUPPRESSED_STATUSES in the triage module", () => {
    // These must match or the tiles and the list drift apart again.
    expect([...DISMISSED_STATUSES].sort()).toEqual([...SUPPRESSED_STATUSES].sort());
  });

  it("is a subset of the declared statuses", () => {
    for (const status of DISMISSED_STATUSES) {
      expect(FINDING_STATUSES).toContain(status);
    }
  });
});

describe("buildFindingsOrderBy", () => {
  it("orders newest first by default", () => {
    expect(buildFindingsOrderBy("newest")).toEqual([{ createdAt: "desc" }]);
  });

  it("reverses for oldest", () => {
    expect(buildFindingsOrderBy("oldest")).toEqual([{ createdAt: "asc" }]);
  });

  it("groups by file with a date tiebreaker", () => {
    expect(buildFindingsOrderBy("file")).toEqual([{ fileLocation: "asc" }, { createdAt: "desc" }]);
  });
});

describe("planSeverityPage", () => {
  const counts = { CRITICAL: 3, HIGH: 5, MEDIUM: 2, LOW: 10, NONE: 0 };

  it("fills the first page from the most severe buckets down", () => {
    expect(planSeverityPage(counts, 1, 5)).toEqual([
      { severity: "CRITICAL", skip: 0, take: 3 },
      { severity: "HIGH", skip: 0, take: 2 },
    ]);
  });

  it("resumes mid-bucket on the next page", () => {
    // This is the case an in-memory sort gets wrong: page 2 must be the next
    // five most severe findings, not the second five by date re-ranked.
    expect(planSeverityPage(counts, 2, 5)).toEqual([
      { severity: "HIGH", skip: 2, take: 3 },
      { severity: "MEDIUM", skip: 0, take: 2 },
    ]);
  });

  it("skips empty buckets entirely", () => {
    expect(planSeverityPage({ CRITICAL: 0, HIGH: 2 }, 1, 5)).toEqual([
      { severity: "HIGH", skip: 0, take: 2 },
    ]);
  });

  it("returns nothing past the end of the data", () => {
    expect(planSeverityPage(counts, 99, 5)).toEqual([]);
  });

  it("never spans more buckets than the column has members", () => {
    const plan = planSeverityPage({ CRITICAL: 1, HIGH: 1, MEDIUM: 1, LOW: 1, INFO: 1 }, 1, 100);
    expect(plan.length).toBeLessThanOrEqual(STORED_SEVERITIES.length);
  });

  it("requests exactly pageSize rows when enough exist", () => {
    const plan = planSeverityPage(counts, 1, 12);
    expect(plan.reduce((sum, slice) => sum + slice.take, 0)).toBe(12);
  });

  it("emits slices in canonical severity order", () => {
    const plan = planSeverityPage(counts, 1, 20);
    const order = plan.map((slice) => STORED_SEVERITIES.indexOf(slice.severity));
    expect(order).toEqual([...order].sort((a, b) => a - b));
  });

  it("tolerates a missing or negative count", () => {
    expect(planSeverityPage({ CRITICAL: -4, HIGH: 2 }, 1, 5)).toEqual([
      { severity: "HIGH", skip: 0, take: 2 },
    ]);
  });

  it("is only used for the severity sort", () => {
    expect(requiresSeverityPlan("severity")).toBe(true);
    expect(requiresSeverityPlan("newest")).toBe(false);
    expect(requiresSeverityPlan("file")).toBe(false);
  });
});

describe("totalPagesFor / resolvePage", () => {
  it("reports one page for an empty result", () => {
    expect(totalPagesFor(0, 20)).toBe(1);
  });

  it("rounds a partial page up", () => {
    expect(totalPagesFor(41, 20)).toBe(3);
  });

  it("pulls a request past the end back to the last real page", () => {
    // Deleting the last finding on page 4 otherwise strands the reader on a
    // blank page with no sign that anything exists.
    expect(resolvePage(4, 25, 20)).toBe(2);
  });

  it("leaves a valid page alone", () => {
    expect(resolvePage(2, 100, 20)).toBe(2);
  });
});

describe("hasActiveFilters", () => {
  it("is false for a default query", () => {
    expect(hasActiveFilters(normalizeFindingsQuery())).toBe(false);
  });

  it.each([
    ["severity", { severity: ["CRITICAL"] }],
    ["type", { type: ["Secret"] }],
    ["status", { status: ["OPEN"] }],
    ["repository", { repositoryId: "repo-1" }],
    ["search", { search: "aws" }],
  ])("is true when %s is set", (_label, patch) => {
    expect(hasActiveFilters(normalizeFindingsQuery(patch))).toBe(true);
  });

  it("is not triggered by pagination or sorting alone", () => {
    expect(hasActiveFilters(normalizeFindingsQuery({ page: 3, sort: "file" }))).toBe(false);
  });
});

describe("searchParams round-trip", () => {
  it("omits defaults so a clean view has a clean URL", () => {
    expect(toSearchParams(normalizeFindingsQuery())).toBe("");
  });

  it("serialises every filter", () => {
    const params = toSearchParams(
      normalizeFindingsQuery({
        page: 2,
        sort: "severity",
        severity: ["CRITICAL", "HIGH"],
        type: ["Secret"],
        status: ["OPEN"],
        repositoryId: "repo-1",
        search: "aws key",
      }),
    );

    expect(params).toContain("page=2");
    expect(params).toContain("sort=severity");
    expect(params).toContain("severity=CRITICAL");
    expect(params).toContain("severity=HIGH");
    expect(params).toContain("type=SECRET");
    expect(params).toContain("status=OPEN");
    expect(params).toContain("repo=repo-1");
    expect(params).toContain("q=aws+key");
  });

  it("parses back to the same normalized query", () => {
    const original = normalizeFindingsQuery({
      page: 3,
      pageSize: 50,
      sort: "file",
      severity: ["CRITICAL"],
      type: ["Secret", "Misconfig"],
      status: ["RESOLVED"],
      repositoryId: "repo-7",
      search: "token",
    });

    const params = new URLSearchParams(toSearchParams(original));
    const asRecord: Record<string, string | string[]> = {};
    for (const key of new Set(params.keys())) {
      const values = params.getAll(key);
      asRecord[key] = values.length > 1 ? values : values[0];
    }

    expect(fromSearchParams(asRecord)).toEqual(original);
  });

  it("survives a hostile searchParams object", () => {
    const parsed = fromSearchParams({
      page: ["-9"],
      pageSize: "1000000",
      severity: "DROP TABLE",
      sort: ["../../etc/passwd"],
      q: " ".repeat(50),
      from: "invalid-date",
      to: "2026-02-31",
      token: "secret-bearer-token",
      snippet: "API_KEY=xyz",
    });

    expect(parsed.page).toBe(1);
    expect(parsed.pageSize).toBe(MAX_PAGE_SIZE);
    expect(parsed.severity).toEqual([]);
    expect(parsed.sort).toBe(DEFAULT_SORT);
    expect(parsed.search).toBeNull();
    expect(parsed.from).toBeNull();
    expect(parsed.to).toBeNull();
    // Sensitive keys in URL are completely ignored
    expect((parsed as any).token).toBeUndefined();
    expect((parsed as any).snippet).toBeUndefined();
  });

  it("handles valid date ranges and swaps when from > to", () => {
    const parsed = fromSearchParams({
      from: "2026-11-20",
      to: "2026-11-10",
    });

    expect(parsed.from).toBe("2026-11-10");
    expect(parsed.to).toBe("2026-11-20");
  });

  it("serialises date range filters into query params", () => {
    const query = normalizeFindingsQuery({
      from: "2026-11-01",
      to: "2026-11-15",
    });

    const params = toSearchParams(query);
    expect(params).toContain("from=2026-11-01");
    expect(params).toContain("to=2026-11-15");
  });

  it("applies date range filter to where clause", () => {
    const query = normalizeFindingsQuery({
      from: "2026-11-01",
      to: "2026-11-15",
    });

    const where = buildFindingsWhere(CONTEXT, query) as any;
    expect(where.createdAt).toBeDefined();
    expect(where.createdAt.gte).toEqual(new Date("2026-11-01T00:00:00.000Z"));
    expect(where.createdAt.lte).toEqual(new Date("2026-11-15T23:59:59.999Z"));
  });

  it("marks hasActiveFilters true when date range is set", () => {
    const q1 = normalizeFindingsQuery({ from: "2026-11-01" });
    expect(hasActiveFilters(q1)).toBe(true);

    const q2 = normalizeFindingsQuery({ to: "2026-11-15" });
    expect(hasActiveFilters(q2)).toBe(true);
  });
});

describe("Assignee filtering (#1921)", () => {
  const ASSIGNEE_CONTEXT = {
    userId: "user-1",
    dismissedFingerprints: [],
    assignedToMeFingerprints: ["fp-mine-1", "fp-mine-2"],
    assignedFingerprints: ["fp-mine-1", "fp-mine-2", "fp-other-1"],
  };

  it("filters to findings assigned to session user when assignee is 'me'", () => {
    const query = normalizeFindingsQuery({ assignee: "me" });
    expect(query.assignee).toBe("me");

    const where = buildFindingsWhere(ASSIGNEE_CONTEXT, query) as any;
    expect(where.AND).toContainEqual({
      fingerprint: { in: ["fp-mine-1", "fp-mine-2"] },
    });
  });

  it("filters to unassigned findings when assignee is 'unassigned'", () => {
    const query = normalizeFindingsQuery({ assignee: "unassigned" });
    expect(query.assignee).toBe("unassigned");

    const where = buildFindingsWhere(ASSIGNEE_CONTEXT, query) as any;
    expect(where.AND).toContainEqual({
      fingerprint: { notIn: ["fp-mine-1", "fp-mine-2", "fp-other-1"] },
    });
  });

  it("parses assignee from searchParams", () => {
    const q1 = fromSearchParams({ assignee: "me" });
    expect(q1.assignee).toBe("me");

    const q2 = fromSearchParams({ assignee: "assigned_to_me" });
    expect(q2.assignee).toBe("me");

    const q3 = fromSearchParams({ assignee: "unassigned" });
    expect(q3.assignee).toBe("unassigned");

    const q4 = fromSearchParams({ assignee: "unknown_value" });
    expect(q4.assignee).toBeNull();
  });

  it("combines assignee filter with severity, type, and search filters", () => {
    const query = normalizeFindingsQuery({
      assignee: "me",
      severity: ["CRITICAL"],
      type: ["SECRET"],
      search: "apiKey",
    });

    const where = buildFindingsWhere(ASSIGNEE_CONTEXT, query) as any;
    expect(where.severity).toEqual({ in: ["CRITICAL"] });
    expect(where.type).toEqual({ in: ["SECRET"] });
    expect(where.AND).toContainEqual({
      fingerprint: { in: ["fp-mine-1", "fp-mine-2"] },
    });
    expect(where.AND.some((clause: any) => clause.OR !== undefined)).toBe(true);
  });

  it("marks hasActiveFilters true when assignee filter is set (#3204)", () => {
    expect(hasActiveFilters(normalizeFindingsQuery({ assignee: "me" }))).toBe(true);
    expect(hasActiveFilters(normalizeFindingsQuery({ assignee: "unassigned" }))).toBe(true);
  });

  it("buildMyFindingsQuery forces assignee=me, status=[OPEN], and sort=severity (#3204)", () => {
    const query = buildMyFindingsQuery({
      status: "DISMISSED",
      sort: "oldest",
      assignee: "unassigned",
      q: "token",
    });

    expect(query.assignee).toBe("me");
    expect(query.status).toEqual(["OPEN"]);
    expect(query.sort).toBe("severity");
    expect(query.search).toBe("token");

    const where = buildFindingsWhere(
      {
        ...ASSIGNEE_CONTEXT,
        accessibleRepositoryIds: ["repo-1", "repo-shared-2"],
      },
      query,
    ) as any;
    expect(where.scanResult.pullRequest.repository.id).toEqual({
      in: ["repo-1", "repo-shared-2"],
    });
    expect(where.AND).toContainEqual({
      fingerprint: { in: ["fp-mine-1", "fp-mine-2"] },
    });
  });

  describe("Baseline scan filtering (#2011)", () => {
    it("filters to BASELINE tag when tab is baseline", () => {
      const query = normalizeFindingsQuery({ tab: "baseline" });
      const where = buildFindingsWhere(CONTEXT, query) as any;
      expect(where.tag).toBe("BASELINE");
    });

    it("filters to BASELINE tag when tag is explicitly BASELINE", () => {
      const query = normalizeFindingsQuery({ tag: "BASELINE" });
      const where = buildFindingsWhere(CONTEXT, query) as any;
      expect(where.tag).toBe("BASELINE");
    });

    it("filters out BASELINE and POST_MERGE findings when tab is prs", () => {
      const query = normalizeFindingsQuery({ tab: "prs" });
      const where = buildFindingsWhere(CONTEXT, query) as any;
      expect(where.AND).toEqual([
        { OR: [{ tag: null }, { tag: { notIn: ["BASELINE", "POST_MERGE"] } }] },
      ]);
    });

    it("round-trips tab and tag in searchParams", () => {
      const q1 = fromSearchParams({ tab: "baseline", tag: "BASELINE" });
      expect(q1.tab).toBe("baseline");
      expect(q1.tag).toBe("BASELINE");

      const params = toSearchParams(q1);
      expect(params).toContain("tab=baseline");
      expect(params).toContain("tag=BASELINE");
    });

    it("marks hasActiveFilters true when tab or tag is set", () => {
      expect(hasActiveFilters(normalizeFindingsQuery({ tab: "baseline" }))).toBe(true);
      expect(hasActiveFilters(normalizeFindingsQuery({ tag: "BASELINE" }))).toBe(true);
    });
  });

  describe("Post-Merge scan filtering (#2167)", () => {
    it("filters to POST_MERGE tag when tab is post_merge or post-merge", () => {
      const q1 = normalizeFindingsQuery({ tab: "post_merge" });
      expect((buildFindingsWhere(CONTEXT, q1) as any).tag).toBe("POST_MERGE");

      const q2 = normalizeFindingsQuery({ tab: "post-merge" });
      expect(q2.tab).toBe("post_merge");
      expect((buildFindingsWhere(CONTEXT, q2) as any).tag).toBe("POST_MERGE");
    });

    it("filters to POST_MERGE tag when tag or source is explicitly POST_MERGE", () => {
      const byTag = normalizeFindingsQuery({ tag: "post_merge" });
      expect(byTag.tag).toBe("POST_MERGE");
      expect((buildFindingsWhere(CONTEXT, byTag) as any).tag).toBe("POST_MERGE");

      const bySource = normalizeFindingsQuery({ source: "post-merge" });
      expect((buildFindingsWhere(CONTEXT, bySource) as any).tag).toBe("POST_MERGE");
    });
  });

  describe("Path prefix filtering (#2018)", () => {
    it("filters to root files when pathPrefix is (root)", () => {
      const query = normalizeFindingsQuery({ pathPrefix: "(root)" });
      const where = buildFindingsWhere(CONTEXT, query) as any;
      expect(where.fileLocation).toEqual({
        not: {
          contains: "/",
        },
      });
    });

    it("filters with startsWith and equals when pathPrefix is a directory", () => {
      const query = normalizeFindingsQuery({ pathPrefix: "src/lib" });
      const where = buildFindingsWhere(CONTEXT, query) as any;
      expect(where.AND).toEqual([
        {
          OR: [
            { fileLocation: { startsWith: "src/lib/" } },
            { fileLocation: { equals: "src/lib" } },
          ],
        },
      ]);
    });

    it("normalizes path with trailing slash", () => {
      const query = normalizeFindingsQuery({ pathPrefix: "src/components/" });
      const where = buildFindingsWhere(CONTEXT, query) as any;
      expect(where.AND).toEqual([
        {
          OR: [
            { fileLocation: { startsWith: "src/components/" } },
            { fileLocation: { equals: "src/components" } },
          ],
        },
      ]);
    });

    it("round-trips path in searchParams", () => {
      const q = fromSearchParams({ path: "src/lib/" });
      expect(q.pathPrefix).toBe("src/lib/");
      const params = toSearchParams(q);
      expect(params).toContain("path=src%2Flib%2F");
    });

    it("marks hasActiveFilters true when pathPrefix is set", () => {
      expect(hasActiveFilters(normalizeFindingsQuery({ pathPrefix: "src/" }))).toBe(true);
      expect(hasActiveFilters(normalizeFindingsQuery({ pathPrefix: "(root)" }))).toBe(true);
    });
  });

  describe("Cursor pagination URL serialization (#2371)", () => {
    it("round-trips cursor, dir=prev, sort, pageSize and filters in searchParams", () => {
      const q = fromSearchParams({
        cursor: "abc123",
        dir: "prev",
        sort: "oldest",
        pageSize: "50",
        severity: "CRITICAL",
      });
      expect(q.cursor).toBe("abc123");
      expect(q.cursorDir).toBe("prev");
      expect(q.sort).toBe("oldest");
      expect(q.pageSize).toBe(50);

      const serialized = toSearchParams(q);
      expect(serialized).toContain("cursor=abc123");
      expect(serialized).toContain("dir=prev");
      expect(serialized).toContain("sort=oldest");
      expect(serialized).toContain("pageSize=50");
      expect(serialized).toContain("severity=CRITICAL");
      expect(serialized).not.toContain("page=");
    });

    it("omits dir=next when navigating forward with a cursor", () => {
      const q = normalizeFindingsQuery({ cursor: "abc123", cursorDir: "next", page: 4 });
      const serialized = toSearchParams(q);
      expect(serialized).toContain("cursor=abc123");
      expect(serialized).not.toContain("dir=");
      expect(serialized).not.toContain("page=");
    });
  });

  it("includes explicit OPEN triage lifecycle rows when filtering by status=OPEN (#2555)", () => {
    const byKey = new Map([
      ["repo-1:fp-explicit-open", { status: "OPEN" }],
      ["repo-1:fp-resolved", { status: "RESOLVED" }],
    ]);
    const ctx = buildFindingsWhereContext("user-1", {
      suppressedFingerprints: [],
      byKey,
    });
    const where = buildFindingsWhere(ctx, normalizeFindingsQuery({ status: ["OPEN"] })) as any;
    expect(where.AND).toContainEqual({
      OR: [
        { fingerprint: { notIn: ["fp-explicit-open", "fp-resolved"] } },
        { fingerprint: { in: ["fp-explicit-open"] } },
      ],
    });
  });

  describe("CWE and OWASP Category filtering (#2655)", () => {
    it("parses CWE and OWASP category identifiers deterministically and drops invalid inputs", () => {
      expect(
        parseCategoryFilter(["cwe-89", "OWASP-A03", "CWE-22", "none", "bogus", "a03:2021"]),
      ).toEqual(["A03:2021", "CWE-22", "CWE-89"]);
    });

    it("adds CWE and OWASP clauses to buildFindingsWhere", () => {
      const qCwe = normalizeFindingsQuery({ category: ["cwe-89"] });
      expect(hasActiveFilters(qCwe)).toBe(true);
      const whereCwe = buildFindingsWhere(CONTEXT, qCwe) as any;
      expect(whereCwe.AND).toContainEqual({ cwe: { in: ["CWE-89"] } });

      const qOwasp = normalizeFindingsQuery({ category: ["A03:2021"] });
      const whereOwasp = buildFindingsWhere(CONTEXT, qOwasp) as any;
      expect(whereOwasp.AND).toHaveLength(1);
      expect(whereOwasp.AND[0].OR).toEqual(
        expect.arrayContaining([
          { owaspCategory: { in: ["A03:2021"] } },
          expect.objectContaining({ complianceTags: expect.any(Object) }),
          expect.objectContaining({ cwe: { in: expect.arrayContaining(["CWE-89", "CWE-79"]) } }),
        ]),
      );
    });

    it("round-trips category filters in searchParams and accepts legacy cwe/owasp params", () => {
      const parsed = fromSearchParams({ cwe: "cwe-798", owasp: "OWASP-A07" });
      expect(parsed.category).toEqual(["A07:2021", "CWE-798"]);
      expect(toSearchParams(parsed)).toBe("category=A07%3A2021&category=CWE-798");
    });
  });

  describe("Confidence filtering (#2656)", () => {
    it("parses valid confidence values, ignores invalid ones, and preserves canonical order", () => {
      expect(parseConfidenceFilter(["low", "HIGH", "bogus", "med", "HIGH"])).toEqual([
        "HIGH",
        "MEDIUM",
        "LOW",
      ]);
      expect(parseConfidenceFilter(["invalid"])).toEqual([]);
    });

    it("adds confidence filter to Prisma where clause and marks hasActiveFilters", () => {
      const normalized = normalizeFindingsQuery({ confidence: ["HIGH", "LOW"] });
      expect(normalized.confidence).toEqual(["HIGH", "LOW"]);
      expect(hasActiveFilters(normalized)).toBe(true);

      const where = buildFindingsWhere(CONTEXT, normalized);
      expect(where.confidence).toEqual({ in: ["HIGH", "LOW"] });
    });

    it("round-trips confidence filters in searchParams while ignoring invalid entries", () => {
      const parsed = fromSearchParams({ confidence: ["bogus", "high"] });
      expect(parsed.confidence).toEqual(["HIGH"]);
      expect(toSearchParams(parsed)).toBe("confidence=HIGH");
    });
  });

  describe("Repository group filtering (#3005)", () => {
    it("round-trips groupId in searchParams and scopes Prisma where to member repository IDs", () => {
      const parsed = fromSearchParams({ group: "grp-checkout" });
      expect(parsed.groupId).toBe("grp-checkout");
      expect(hasActiveFilters(parsed)).toBe(true);
      expect(toSearchParams(parsed)).toBe("group=grp-checkout");

      const scoped = normalizeFindingsQuery({
        groupId: "grp-checkout",
        groupRepositoryIds: ["repo-1", "repo-2"],
      });
      const where = buildFindingsWhere(CONTEXT, scoped) as any;
      expect(where.scanResult.pullRequest.repository.id).toEqual({ in: ["repo-1", "repo-2"] });

      // Intersects single repo with group members
      const mismatch = normalizeFindingsQuery({
        groupId: "grp-checkout",
        groupRepositoryIds: ["repo-1"],
        repositoryId: "repo-outside",
      });
      const mismatchWhere = buildFindingsWhere(CONTEXT, mismatch) as any;
      expect(mismatchWhere.scanResult.pullRequest.repository.id).toBe("__none__");
    });
  });

  describe("Secret type filtering (#3006)", () => {
    it("round-trips valid secretType in searchParams, drops unknown values, and builds SECRET where clause", () => {
      const parsed = fromSearchParams({ type: "SECRET", secretType: "aws-access-key-id" });
      expect(parsed.secretType).toBe("aws-access-key-id");
      expect(hasActiveFilters(parsed)).toBe(true);
      expect(toSearchParams(parsed)).toContain("secretType=aws-access-key-id");

      const where = buildFindingsWhere(CONTEXT, parsed) as any;
      expect(where.type).toBe("SECRET");
      expect(where.AND).toHaveLength(1);
      expect(where.AND[0].OR.length).toBeGreaterThan(0);

      const bogus = fromSearchParams({ secretType: "not-a-secret-type" });
      expect(bogus.secretType).toBeUndefined();
    });
  });
});
