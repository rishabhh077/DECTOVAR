/**
 * Formatting for numbers, sizes, times and durations. Pure functions, unit-tested.
 * Everything renders as text; nothing here produces markup.
 */

const nf0 = new Intl.NumberFormat("en-GB", { maximumFractionDigits: 0 });
const nf1 = new Intl.NumberFormat("en-GB", { maximumFractionDigits: 1, minimumFractionDigits: 0 });

/** 1234 → "1,234"; null → "–". */
export function formatInt(n: number | null | undefined): string {
  if (n == null || !Number.isFinite(n)) return "–";
  return nf0.format(Math.round(n));
}

/** Compact counts: 950 → "950", 12_400 → "12.4k", 3_200_000 → "3.2M". */
/** "1 alert", "3 alerts", "1,548 flows": the count with its noun, singular when it is one. */
export function formatCount(n: number, one: string, many = `${one}s`): string {
  return `${formatInt(n)} ${n === 1 ? one : many}`;
}

export function formatCompact(n: number | null | undefined): string {
  if (n == null || !Number.isFinite(n)) return "–";
  const abs = Math.abs(n);
  const sign = n < 0 ? "-" : "";
  if (abs < 1000) return sign + nf0.format(abs);
  if (abs < 1_000_000) return sign + trim(abs / 1000) + "k";
  if (abs < 1_000_000_000) return sign + trim(abs / 1_000_000) + "M";
  return sign + trim(abs / 1_000_000_000) + "B";
}

function trim(v: number): string {
  return v >= 100 ? nf0.format(v) : nf1.format(v);
}

const BYTE_UNITS = ["B", "KB", "MB", "GB", "TB", "PB"] as const;

/** Decimal byte sizes (1 KB = 1000 B), as network tooling reports them. */
export function formatBytes(n: number | null | undefined): string {
  if (n == null || !Number.isFinite(n) || n < 0) return "–";
  if (n < 1000) return `${nf0.format(n)} B`;
  let i = 0;
  let v = n;
  while (v >= 1000 && i < BYTE_UNITS.length - 1) {
    v /= 1000;
    i++;
  }
  return `${trim(v)} ${BYTE_UNITS[i]}`;
}

/** Bits per second from bytes per second. */
export function formatBitrate(bytesPerSecond: number | null | undefined): string {
  if (bytesPerSecond == null || !Number.isFinite(bytesPerSecond) || bytesPerSecond < 0) return "–";
  const bits = bytesPerSecond * 8;
  const units = ["bps", "kbps", "Mbps", "Gbps", "Tbps"];
  let i = 0;
  let v = bits;
  while (v >= 1000 && i < units.length - 1) {
    v /= 1000;
    i++;
  }
  return `${trim(v)} ${units[i]}`;
}

/** 0.873 → "87.3%"; digits default to 1. */
export function formatPercent(ratio: number | null | undefined, digits = 1): string {
  if (ratio == null || !Number.isFinite(ratio)) return "–";
  return `${(ratio * 100).toFixed(digits)}%`;
}

/** Milliseconds as a short duration: 840 → "840 ms", 4200 → "4.2 s", 95_000 → "1 min 35 s". */
export function formatDurationMs(ms: number | null | undefined): string {
  if (ms == null || !Number.isFinite(ms) || ms < 0) return "–";
  if (ms < 1000) return `${nf0.format(ms)} ms`;
  const s = ms / 1000;
  if (s < 60) return `${nf1.format(s)} s`;
  return formatDurationS(s);
}

/** Seconds as a short duration: 95 → "1 min 35 s", 7260 → "2 h 1 min", 90000 → "1 d 1 h". */
export function formatDurationS(s: number | null | undefined): string {
  if (s == null || !Number.isFinite(s) || s < 0) return "–";
  if (s < 60) return `${nf0.format(s)} s`;
  const d = Math.floor(s / 86400);
  const h = Math.floor((s % 86400) / 3600);
  const m = Math.floor((s % 3600) / 60);
  const sec = Math.floor(s % 60);
  if (d > 0) return h > 0 ? `${d} d ${h} h` : `${d} d`;
  if (h > 0) return m > 0 ? `${h} h ${m} min` : `${h} h`;
  return sec > 0 ? `${m} min ${sec} s` : `${m} min`;
}

/**
 * Relative time against `now`: "just now", "42 s ago", "5 min ago", "3 h ago", "2 d ago",
 * then an absolute date. Future times (clock skew) read as "just now".
 */
export function formatRelative(iso: string | null | undefined, now: number = Date.now()): string {
  if (!iso) return "–";
  const t = Date.parse(iso);
  if (Number.isNaN(t)) return "–";
  const diff = Math.round((now - t) / 1000);
  if (diff < 5) return "just now";
  if (diff < 60) return `${diff} s ago`;
  if (diff < 3600) return `${Math.floor(diff / 60)} min ago`;
  if (diff < 86400) return `${Math.floor(diff / 3600)} h ago`;
  if (diff < 7 * 86400) return `${Math.floor(diff / 86400)} d ago`;
  return formatDate(iso);
}

/** "29 Dec 2026, 14:05:09 UTC". The product reports in UTC, like the API. */
export function formatDateTime(iso: string | null | undefined, opts: { seconds?: boolean } = {}): string {
  if (!iso) return "–";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "–";
  const date = d.toLocaleDateString("en-GB", { day: "2-digit", month: "short", year: "numeric", timeZone: "UTC" });
  const time = d.toLocaleTimeString("en-GB", {
    hour: "2-digit",
    minute: "2-digit",
    second: opts.seconds === false ? undefined : "2-digit",
    hour12: false,
    timeZone: "UTC",
  });
  return `${date}, ${time} UTC`;
}

/** "14:05:09" in UTC, for dense live lists. */
export function formatClock(iso: string | null | undefined): string {
  if (!iso) return "–";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "–";
  return d.toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false, timeZone: "UTC" });
}

export function formatDate(iso: string | null | undefined): string {
  if (!iso) return "–";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "–";
  return d.toLocaleDateString("en-GB", { day: "2-digit", month: "short", year: "numeric", timeZone: "UTC" });
}

/** "10.0.4.12:22" or "[2001:db8::1]:443"; port null → address alone. */
export function formatEndpoint(ip: string | null | undefined, port?: number | null): string {
  if (!ip) return "–";
  if (port == null) return ip;
  return ip.includes(":") ? `[${ip}]:${port}` : `${ip}:${port}`;
}

/** Confidence 0–1 as a word and a percentage, for screen readers and tooltips. */
export function formatConfidence(c: number | null | undefined): string {
  if (c == null || !Number.isFinite(c)) return "–";
  const word = c >= 0.85 ? "High" : c >= 0.6 ? "Moderate" : "Low";
  return `${word} (${Math.round(c * 100)}%)`;
}

/** Observed value with unit, e.g. 214 + "ports" → "214 ports". */
export function formatMeasure(v: number | string | null | undefined, unit: string | null | undefined): string {
  if (v == null || v === "") return "–";
  const s = typeof v === "number" ? (Number.isInteger(v) ? formatInt(v) : nf1.format(v)) : v;
  return unit ? `${s} ${unit}` : s;
}

/** Signed change between two counts, as text and a direction. */
export function formatDelta(current: number, previous: number): { text: string; direction: "up" | "down" | "flat" } {
  if (previous === 0 && current === 0) return { text: "no change", direction: "flat" };
  if (previous === 0) return { text: `+${formatInt(current)} from none`, direction: "up" };
  const change = (current - previous) / previous;
  if (Math.abs(change) < 0.005) return { text: "no change", direction: "flat" };
  const pct = `${change > 0 ? "+" : "−"}${Math.abs(change * 100).toFixed(0)}%`;
  return { text: pct, direction: change > 0 ? "up" : "down" };
}
