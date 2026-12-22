import { describe, expect, it } from "vitest";
import { analyzeGradeTrendAndRegressions } from "./grade-regression-alerter";
import { evaluateRepositoryGradeTrajectory } from "./security-grade";

describe("grade-regression-alerter", () => {
  it("detects grade drops and steep negative velocity via evaluateRepositoryGradeTrajectory", () => {
    const res = evaluateRepositoryGradeTrajectory([
      { weekLabel: "W1", score: 95 }, // A
      { weekLabel: "W2", score: 92 }, // A
      { weekLabel: "W3", score: 72 }, // C -> 2-tier drop + 20pt drop
    ]);

    expect(res.alertTriggered).toBe(true);
    expect(res.trajectory).toBe("DEGRADING");
    expect(res.previousGrade).toBe("A");
    expect(res.currentGrade).toBe("C");
    expect(res.gradeDropSteps).toBe(2);
    expect(res.velocityPerWeek).toBeLessThan(0);
    expect(res.reasons).toHaveLength(2);
  });

  it("identifies improving trajectories and handles sparse null weeks without false alerts", () => {
    const improving = evaluateRepositoryGradeTrajectory([
      { weekLabel: "W1", score: null },
      { weekLabel: "W2", score: 65 },
      { weekLabel: "W3", score: null },
      { weekLabel: "W4", score: 85 },
      { weekLabel: "W5", score: 94 },
    ]);

    expect(improving.alertTriggered).toBe(false);
    expect(improving.trajectory).toBe("IMPROVING");
    expect(improving.velocityPerWeek).toBeGreaterThan(0);

    const sparse = analyzeGradeTrendAndRegressions([
      { weekLabel: "W1", score: null, grade: "N/A" },
      { weekLabel: "W2", score: 90, grade: "A" },
    ]);
    expect(sparse.trajectory).toBe("INSUFFICIENT_DATA");
    expect(sparse.alertTriggered).toBe(false);
  });
});
