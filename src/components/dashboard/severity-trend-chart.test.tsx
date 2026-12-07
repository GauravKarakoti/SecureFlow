/**
 * @vitest-environment jsdom
 */
import "@testing-library/jest-dom/vitest";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import React from "react";
import SeverityTrendChart from "./severity-trend-chart";

vi.mock("recharts", () => ({
  ResponsiveContainer: ({ children }: { children: React.ReactNode }) => (
    <div data-testid="severity-responsive-container">{children}</div>
  ),
  BarChart: ({ data, children }: { data: unknown[]; children: React.ReactNode }) => (
    <svg data-testid="severity-bar-chart" data-count={data?.length}>
      {children}
    </svg>
  ),
  Bar: ({ dataKey, name, stackId }: { dataKey: string; name: string; stackId: string }) => (
    <g data-testid={`bar-${dataKey}`} data-name={name} data-stack={stackId} />
  ),
  CartesianGrid: () => <g data-testid="cartesian-grid" />,
  XAxis: () => <g data-testid="x-axis" />,
  YAxis: () => <g data-testid="y-axis" />,
  Tooltip: () => <div data-testid="chart-tooltip" />,
  Legend: () => <div data-testid="chart-legend" />,
}));

describe("SeverityTrendChart (#2503)", () => {
  const sampleData = [
    { date: "Sep 18", critical: 2, high: 3, medium: 1, low: 0 },
    { date: "Sep 19", critical: 1, high: 2, medium: 2, low: 4 },
  ];

  const repositories = [
    { id: "repo-1", fullName: "acme/api-gateway" },
    { id: "repo-2", fullName: "acme/frontend" },
  ];

  beforeEach(() => {
    vi.clearAllMocks();
  });

  it("renders stacked severity bars and a screen-reader accessible data table", () => {
    render(<SeverityTrendChart initialData={sampleData} repositories={repositories} />);

    expect(screen.getByText("Findings Trend by Severity")).toBeInTheDocument();
    expect(
      screen.getAllByText(/Daily findings per severity over the last 30 days/).length,
    ).toBeGreaterThanOrEqual(2);
    expect(screen.getByTestId("severity-bar-chart")).toHaveAttribute("data-count", "2");
    expect(screen.getByTestId("bar-critical")).toHaveAttribute("data-stack", "severity");
    expect(screen.getByTestId("bar-high")).toHaveAttribute("data-stack", "severity");
    expect(screen.getByTestId("bar-medium")).toHaveAttribute("data-stack", "severity");
    expect(screen.getByTestId("bar-low")).toHaveAttribute("data-stack", "severity");

    // Screen-reader region, summary text, and data table
    expect(
      screen.getByRole("region", { name: "Findings per severity over the last 30 days" }),
    ).toBeInTheDocument();
    expect(
      screen.getByText(/Total findings: 15 \(Critical: 3, High: 5, Medium: 3, Low: 4\)/),
    ).toBeInTheDocument();

    const table = screen.getByRole("table");
    expect(table).toBeInTheDocument();
    expect(screen.getByText("Sep 18")).toBeInTheDocument();
    expect(screen.getByText("Sep 19")).toBeInTheDocument();
  });

  it("renders an empty state when there are no findings in the selected range", () => {
    render(
      <SeverityTrendChart
        initialData={[
          { date: "Sep 18", critical: 0, high: 0, medium: 0, low: 0 },
          { date: "Sep 19", critical: 0, high: 0, medium: 0, low: 0 },
        ]}
        repositories={repositories}
      />,
    );

    expect(screen.getByText("No Findings Trend Data")).toBeInTheDocument();
    expect(
      screen.getByText("No security findings were recorded in the last 30 days."),
    ).toBeInTheDocument();
    expect(screen.queryByTestId("severity-bar-chart")).not.toBeInTheDocument();
  });

  it("refreshes chart data when changing time range and repository filter", async () => {
    const fetchMock = vi
      .spyOn(globalThis, "fetch")
      .mockResolvedValueOnce({
        ok: true,
        json: async () => ({
          rangeDays: 7,
          repositoryId: "all",
          severityTrend: [{ date: "Sep 19", critical: 1, high: 0, medium: 0, low: 0 }],
        }),
      } as Response)
      .mockResolvedValueOnce({
        ok: true,
        json: async () => ({
          rangeDays: 7,
          repositoryId: "repo-2",
          severityTrend: [],
        }),
      } as Response);

    render(<SeverityTrendChart initialData={sampleData} repositories={repositories} />);

    // Select 7d range
    fireEvent.click(screen.getByRole("button", { name: "7d" }));

    await waitFor(() => {
      expect(fetchMock).toHaveBeenCalledWith(
        "/api/dashboard/severity-trend?range=7",
        expect.objectContaining({ method: "GET" }),
      );
      expect(screen.getByTestId("severity-bar-chart")).toHaveAttribute("data-count", "1");
    });

    // Filter by repository repo-2 (returns empty trend -> empty state with repo name)
    fireEvent.change(screen.getByLabelText("Filter findings trend by repository"), {
      target: { value: "repo-2" },
    });

    await waitFor(() => {
      expect(fetchMock).toHaveBeenLastCalledWith(
        "/api/dashboard/severity-trend?range=7&repositoryId=repo-2",
        expect.objectContaining({ method: "GET" }),
      );
      expect(screen.getByText("No Findings Trend Data")).toBeInTheDocument();
      expect(
        screen.getByText(
          "No security findings were recorded for acme/frontend in the last 7 days.",
        ),
      ).toBeInTheDocument();
    });
  });
});
