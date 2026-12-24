import { describe, expect, it } from "vitest";
import rawChangelog from "@/data/changelog.json";
import {
  compareVersions,
  getChangelogEntries,
  getEntriesNewerThan,
  getLatestChangelogVersion,
  isValidSemver,
  resolveWhatsNewState,
} from "./index";

describe("changelog data & helpers (#3080)", () => {
  it("loads a valid, non-empty changelog data file with docs links and unique IDs", () => {
    const entries = getChangelogEntries();
    expect(Array.isArray(rawChangelog)).toBe(true);
    expect(entries.length).toBeGreaterThanOrEqual(4);

    const ids = new Set<string>();
    for (const entry of entries) {
      expect(ids.has(entry.id)).toBe(false);
      ids.add(entry.id);
      expect(isValidSemver(entry.version)).toBe(true);
      expect(entry.date).toMatch(/^\d{4}-\d{2}-\d{2}$/);
      expect(entry.title.length).toBeGreaterThan(3);
      expect(entry.summary.length).toBeGreaterThan(10);
      expect(entry.docsUrl).toMatch(/^(https?:\/\/|\/)/);
    }

    // Ordered newest version first
    for (let i = 1; i < entries.length; i++) {
      expect(compareVersions(entries[i - 1]!.version, entries[i]!.version)).toBeGreaterThanOrEqual(
        0,
      );
    }
  });

  it("compares semantic versions accurately", () => {
    expect(compareVersions("4.3.0", "4.1.0")).toBe(1);
    expect(compareVersions("4.1.0", "4.3.0")).toBe(-1);
    expect(compareVersions("4.3.0", "v4.3.0")).toBe(0);
    expect(compareVersions("4.10.0", "4.2.9")).toBe(1);
    expect(compareVersions("4.3.0", "4.3.0-rc.1")).toBe(1);
  });

  it("returns only entries newer than the user's last seen version", () => {
    const entries = getChangelogEntries();
    const newer = getEntriesNewerThan("4.1.0", entries);
    expect(newer.length).toBeGreaterThanOrEqual(2);
    expect(newer.every((e) => compareVersions(e.version, "4.1.0") > 0)).toBe(true);
    expect(newer.some((e) => e.version === "4.1.0")).toBe(false);
  });

  it("returns empty list when user is already on the latest version", () => {
    const latest = getLatestChangelogVersion();
    const newer = getEntriesNewerThan(latest);
    expect(newer).toEqual([]);
  });

  it("returns no unread entries and marks baseline initialization for new users on first login", () => {
    const latest = getLatestChangelogVersion();

    const firstLoginUnset = resolveWhatsNewState({ lastSeenVersion: null });
    expect(firstLoginUnset.unreadEntries).toEqual([]);
    expect(firstLoginUnset.unreadCount).toBe(0);
    expect(firstLoginUnset.hasUnread).toBe(false);
    expect(firstLoginUnset.shouldInitializeBaseline).toBe(true);
    expect(firstLoginUnset.latestVersion).toBe(latest);

    const explicitNewUser = resolveWhatsNewState({
      lastSeenVersion: "4.0.0",
      isNewUser: true,
    });
    expect(explicitNewUser.unreadEntries).toEqual([]);
    expect(explicitNewUser.hasUnread).toBe(false);
  });
});
