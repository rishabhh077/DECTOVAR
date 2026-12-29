import { describe, expect, it } from "vitest";
import { attachmentName } from "@/lib/api/endpoints";
import { readContent, shownOf } from "@/lib/api/report-content";
import type { RuleDetectionStat } from "@/lib/api/types";
import { buildReportRequest } from "./create-report";
import { triageSplit } from "./detections";

const f = { title: "", window: "24h" as const, origin: "all" as const, incidentId: "i-1" };

describe("report request (contract v1.6)", () => {
  it("a summary sends window and origin, never incident_id", () => {
    expect(buildReportRequest("summary", f)).toEqual({ kind: "summary", window: "24h" });
    expect(buildReportRequest("summary", { ...f, origin: "simulation", title: " Weekly " })).toEqual({
      kind: "summary",
      window: "24h",
      origin: "simulation",
      title: "Weekly",
    });
  });
  it("an incident report sends only incident_id (and a title)", () => {
    expect(buildReportRequest("incident", { ...f, origin: "live" })).toEqual({ kind: "incident", incident_id: "i-1" });
  });
});

describe("report content", () => {
  it("says both numbers when a list was cut short", () => {
    expect(shownOf(50, 210)).toBe("50 of 210");
    expect(shownOf(3, 3)).toBe("3");
    expect(shownOf(3, undefined)).toBe("3");
  });
  it("recognises the two kinds and rejects anything else", () => {
    expect(readContent({ kind: "summary", events: {}, alerts: {} })?.kind).toBe("summary");
    expect(readContent({ kind: "incident", incident: {} })?.kind).toBe("incident");
    expect(readContent({ kind: "summary" })).toBeNull();
    expect(readContent(null)).toBeNull();
  });
  it("takes the download name from Content-Disposition without path parts", () => {
    expect(attachmentName('attachment; filename="dectovar-x-20261229.pdf"', "f.pdf")).toBe("dectovar-x-20261229.pdf");
    expect(attachmentName('attachment; filename="../../evil.pdf"', "f.pdf")).toBe("..-..-evil.pdf");
    expect(attachmentName(null, "f.pdf")).toBe("f.pdf");
  });
});

describe("detections split", () => {
  it("untriaged is what is left after resolved and false positives", () => {
    const r = { alerts: 10, resolved: 3, false_positives: 2 } as RuleDetectionStat;
    expect(triageSplit(r)).toEqual({ resolved: 3, fp: 2, untriaged: 5 });
  });
});
