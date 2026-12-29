import { describe, expect, it } from "vitest";
import {
  formatBitrate,
  formatBytes,
  formatCompact,
  formatConfidence,
  formatDateTime,
  formatDelta,
  formatDurationMs,
  formatDurationS,
  formatEndpoint,
  formatInt,
  formatMeasure,
  formatPercent,
  formatRelative,
} from "./format";

describe("numbers", () => {
  it("formats integers and missing values", () => {
    expect(formatInt(1234567)).toBe("1,234,567");
    expect(formatInt(null)).toBe("–");
    expect(formatInt(Number.NaN)).toBe("–");
  });
  it("compacts counts", () => {
    expect(formatCompact(950)).toBe("950");
    expect(formatCompact(12_400)).toBe("12.4k");
    expect(formatCompact(3_200_000)).toBe("3.2M");
    expect(formatCompact(-1500)).toBe("-1.5k");
  });
  it("formats percentages", () => {
    expect(formatPercent(0.873)).toBe("87.3%");
    expect(formatPercent(1, 0)).toBe("100%");
    expect(formatPercent(undefined)).toBe("–");
  });
  it("describes change between windows", () => {
    expect(formatDelta(0, 0)).toEqual({ text: "no change", direction: "flat" });
    expect(formatDelta(5, 0)).toEqual({ text: "+5 from none", direction: "up" });
    expect(formatDelta(15, 10)).toEqual({ text: "+50%", direction: "up" });
    expect(formatDelta(5, 10)).toEqual({ text: "−50%", direction: "down" });
  });
});

describe("sizes and rates", () => {
  it("uses decimal byte units", () => {
    expect(formatBytes(999)).toBe("999 B");
    expect(formatBytes(1500)).toBe("1.5 KB");
    expect(formatBytes(2_000_000_000)).toBe("2 GB");
    expect(formatBytes(-1)).toBe("–");
  });
  it("converts bytes per second to bits", () => {
    expect(formatBitrate(125_000)).toBe("1 Mbps");
    expect(formatBitrate(100)).toBe("800 bps");
  });
});

describe("durations", () => {
  it("formats milliseconds", () => {
    expect(formatDurationMs(840)).toBe("840 ms");
    expect(formatDurationMs(4200)).toBe("4.2 s");
    expect(formatDurationMs(95_000)).toBe("1 min 35 s");
  });
  it("formats seconds", () => {
    expect(formatDurationS(42)).toBe("42 s");
    expect(formatDurationS(7260)).toBe("2 h 1 min");
    expect(formatDurationS(90_000)).toBe("1 d 1 h");
    expect(formatDurationS(3600)).toBe("1 h");
  });
});

describe("times", () => {
  const now = Date.parse("2026-12-29T12:00:00.000Z");
  it("formats relative time, treating the future as now", () => {
    expect(formatRelative("2026-12-29T12:00:02.000Z", now)).toBe("just now");
    expect(formatRelative("2026-12-29T12:00:30.000Z", now)).toBe("just now");
    expect(formatRelative("2026-12-29T11:59:18.000Z", now)).toBe("42 s ago");
    expect(formatRelative("2026-12-29T11:55:00.000Z", now)).toBe("5 min ago");
    expect(formatRelative("2026-12-29T09:00:00.000Z", now)).toBe("3 h ago");
    expect(formatRelative("2026-12-27T12:00:00.000Z", now)).toBe("2 d ago");
    expect(formatRelative("2026-11-01T12:00:00.000Z", now)).toBe("01 Nov 2026");
    expect(formatRelative("not a date", now)).toBe("–");
  });
  it("reports absolute times in UTC", () => {
    expect(formatDateTime("2026-12-29T14:05:09.123Z")).toBe("29 Dec 2026, 14:05:09 UTC");
  });
});

describe("network and evidence", () => {
  it("formats endpoints, bracketing IPv6", () => {
    expect(formatEndpoint("10.0.4.12", 22)).toBe("10.0.4.12:22");
    expect(formatEndpoint("2001:db8::1", 443)).toBe("[2001:db8::1]:443");
    expect(formatEndpoint("10.0.4.12", null)).toBe("10.0.4.12");
    expect(formatEndpoint(null)).toBe("–");
  });
  it("formats measures and confidence", () => {
    expect(formatMeasure(214, "ports")).toBe("214 ports");
    expect(formatMeasure(2.55, "s")).toBe("2.6 s");
    expect(formatMeasure("94%", null)).toBe("94%");
    expect(formatMeasure(null, "s")).toBe("–");
    expect(formatConfidence(0.9)).toBe("High (90%)");
    expect(formatConfidence(0.4)).toBe("Low (40%)");
  });
  it("never interprets markup", () => {
    expect(formatMeasure("<img src=x onerror=alert(1)>", null)).toBe("<img src=x onerror=alert(1)>");
  });
});
