import { describe, expect, it } from "vitest";
import { loginHref, safeReturnPath } from "./session";

describe("return paths", () => {
  it("keeps same-origin paths", () => {
    expect(safeReturnPath("/incidents/abc?tab=evidence")).toBe("/incidents/abc?tab=evidence");
  });
  it("rejects anything that could leave the origin", () => {
    for (const bad of ["https://evil.example", "//evil.example", "/\\evil.example", "javascript:alert(1)", "", null, undefined]) {
      expect(safeReturnPath(bad)).toBe("/command");
    }
  });
  it("does not loop back to the login page", () => {
    expect(safeReturnPath("/login?next=/x")).toBe("/command");
  });
  it("builds the login link", () => {
    expect(loginHref("/live")).toBe("/login?next=%2Flive");
    expect(loginHref("/")).toBe("/login");
    expect(loginHref("//evil")).toBe("/login");
  });
});
