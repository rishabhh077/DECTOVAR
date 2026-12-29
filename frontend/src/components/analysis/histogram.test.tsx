// @vitest-environment jsdom
import { cleanup, render, screen, within } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import type { ScoreDistribution } from "@/lib/api/types";
import { ScoreHistogram, ScoreTable, binSide, thresholdPosition } from "./model";

afterEach(cleanup);

// Fixture data for unit tests only; the screen shows what the API returns.
const dist = (threshold: number): ScoreDistribution => ({
  threshold,
  bins: [
    { from: 0.5, to: 0.55, count: 300 },
    { from: 0.55, to: 0.6, count: 392 },
    { from: 0.6, to: 0.65, count: 300 },
    { from: 0.65, to: 0.7, count: 368 },
  ],
});
const sideOf = (range: string) => {
  const row = screen.getByText(range).closest("tr") as HTMLElement;
  return within(row).getAllByRole("cell").at(-1)?.textContent;
};

describe("score histogram, threshold inside a bin (D41)", () => {
  it("takes the flagged count from the API, not from the bins", () => {
    render(<ScoreHistogram d={dist(0.623)} flaggedCount={840} />);
    expect(screen.getByText("840 of 1,360 flows at or above 0.623")).toBeTruthy();
  });
  it("shows no count while the API count is loading or failed", () => {
    render(<ScoreHistogram d={dist(0.623)} flaggedCount={null} />);
    expect(screen.queryByText(/flows at or above/)).toBeNull();
  });
  it("labels the bin that holds the threshold as containing it, in the legend and the table", () => {
    render(<ScoreHistogram d={dist(0.623)} flaggedCount={840} />);
    expect(screen.getByText("Contains the threshold")).toBeTruthy();
    cleanup();
    render(<ScoreTable d={dist(0.623)} />);
    expect(sideOf("0.55–0.60")).toBe("below");
    expect(sideOf("0.60–0.65")).toBe("contains the threshold");
    expect(sideOf("0.65–0.70")).toBe("at or above");
  });
  it("draws the threshold line at its true position inside the bin", () => {
    // Bin 3 of 4 starts at 50%; 0.623 is 46% of the way through it: 50 + 11.5 = 61.5%.
    expect(thresholdPosition(dist(0.623).bins, 0.623)).toBeCloseTo(61.5, 5);
  });
});

describe("score histogram, threshold exactly on a bin edge (D41)", () => {
  it("puts the bin above the edge at or above and the one below it below, with no containing bin", () => {
    render(<ScoreTable d={dist(0.6)} />);
    expect(sideOf("0.55–0.60")).toBe("below");
    expect(sideOf("0.60–0.65")).toBe("at or above");
    expect(screen.queryByText("contains the threshold")).toBeNull();
    cleanup();
    render(<ScoreHistogram d={dist(0.6)} flaggedCount={668} />);
    expect(screen.queryByText("Contains the threshold")).toBeNull();
    expect(thresholdPosition(dist(0.6).bins, 0.6)).toBe(50);
  });
  it("treats the top edge of the last bin as inside it, since that bin is closed", () => {
    const b = dist(0.7).bins;
    expect(binSide(b[3], 0.7, true)).toBe("contains");
    expect(binSide(b[2], 0.65, false)).toBe("below");
  });
});
