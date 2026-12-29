// @vitest-environment jsdom
import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import type { ModelInfo } from "@/lib/api/types";
import { detectionEdge, limitSweeps, type LimitRow } from "./evaluation";
import { ModelState, topShares } from "./model";

afterEach(cleanup);

// Fixture data for unit tests only.
const notTrained: ModelInfo = {
  status: "not_trained",
  name: "phantom-isolation-forest",
  version: "1",
  trained_at: null,
  training_rows: null,
  dataset: null,
  features: [{ name: "log_bytes_out", description: "Bytes sent by the source, log(1 + x)" }],
  threshold: null,
  evaluation: null,
  reason: "No training dataset installed.",
  train_command: "cd backend && .venv/bin/python -m dectovar.phantom.train",
};

describe("PHANTOM not trained", () => {
  it("shows the reason and the command, and no figures", () => {
    const { container } = render(<ModelState m={notTrained} />);
    expect(screen.getByText("The model is not trained")).toBeTruthy();
    expect(screen.getByText("No training dataset installed.")).toBeTruthy();
    expect(screen.getByText(notTrained.train_command!)).toBeTruthy();
    expect(screen.getByRole("button", { name: "Copy command" })).toBeTruthy();
    expect(container.textContent).not.toMatch(/\d+(\.\d+)?\s?%|Threshold|Training rows/);
  });
});

const row = (attack: string, value: number, detected: number, others: string[] = []): LimitRow => ({
  attack,
  rule: "ares.port_scan.vertical",
  unit: "ports per minute",
  value,
  trials: 5,
  detected,
  recall: detected / 5,
  other_rules_on_misses: others,
});

describe("detection limits", () => {
  it("groups by attack in sweep order and finds where detection starts", () => {
    const g = limitSweeps([row("A", 0.5, 1), row("A", 1, 5), row("A", 2, 5), row("B", 5, 0, ["ares.x"]), row("B", 10, 2)]);
    expect(g.map((x) => [x.attack, x.steps.length, x.edge])).toEqual([
      ["A", 3, { kind: "from", value: 1 }],
      ["B", 2, { kind: "never", value: null }],
    ]);
    expect(g[1].others).toEqual(["ares.x"]);
  });
});

describe("feature shares", () => {
  it("lists the largest shares first", () => {
    const f = [
      { name: "a", value: 1, baseline_median: 0, contribution: 0.1 },
      { name: "b", value: 1, baseline_median: 0, contribution: 0.6 },
      { name: "c", value: 1, baseline_median: 0, contribution: 0.3 },
    ];
    expect(topShares(f, 2).map((x) => x.name)).toEqual(["b", "c"]);
    expect(topShares(null)).toEqual([]);
  });
});

describe("detection edge", () => {
  const st = (pairs: [number, number][]) => pairs.map(([value, recall]) => ({ value, recall }));
  it("reads sweeps that get harder as the value rises (spread over minutes)", () => {
    // DETECTION_LIMITS.md: 40 sources x 3, misses at 240 and 480, detected at 120 and below.
    expect(detectionEdge(st([[5, 1], [15, 1], [30, 1], [60, 1], [120, 1], [240, 0], [480, 0]]))).toEqual({ kind: "up_to", value: 120 });
  });
  it("reads sweeps that get easier, and the edge cases", () => {
    expect(detectionEdge(st([[5, 0], [10, 0], [15, 1], [20, 1]]))).toEqual({ kind: "from", value: 15 });
    expect(detectionEdge(st([[1, 1], [2, 1]]))).toEqual({ kind: "always", value: 1 });
    expect(detectionEdge(st([[1, 0.4], [2, 1], [3, 0.6]]))).toEqual({ kind: "mixed", value: null });
  });
});
