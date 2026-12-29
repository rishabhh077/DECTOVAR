/** Chart chrome from the palette: recessive hairline grid and axes, text in text inks. */
export const CHART = {
  grid: "oklch(1 0 0 / 0.06)",
  axis: "oklch(1 0 0 / 0.12)",
  tick: { fill: "oklch(0.66 0.012 170)", fontSize: 11.5, fontFamily: "var(--font-red-hat-text)" },
  cursor: "oklch(1 0 0 / 0.18)",
  surface: "#101413",
  cyan: "var(--dv-cyan)",
  emerald: "var(--dv-emerald)",
  neutral: "oklch(0.74 0.025 255)",
} as const;
