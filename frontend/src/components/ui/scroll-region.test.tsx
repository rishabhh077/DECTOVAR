// @vitest-environment jsdom
import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ScrollRegion } from "./scroll-region";

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

const size = (scroll: number, client: number) => {
  vi.spyOn(HTMLElement.prototype, "scrollWidth", "get").mockReturnValue(scroll);
  vi.spyOn(HTMLElement.prototype, "clientWidth", "get").mockReturnValue(client);
  vi.spyOn(HTMLElement.prototype, "scrollHeight", "get").mockReturnValue(100);
  vi.spyOn(HTMLElement.prototype, "clientHeight", "get").mockReturnValue(100);
};

describe("ScrollRegion (D29, D39)", () => {
  it("is a named tab stop while its content overflows", () => {
    size(610, 286);
    render(<ScrollRegion label="Flows scored above the threshold, scrolls sideways"><table><tbody><tr><td>x</td></tr></tbody></table></ScrollRegion>);
    const region = screen.getByRole("region", { name: "Flows scored above the threshold, scrolls sideways" });
    expect(region.tabIndex).toBe(0);
  });
  it("adds no tab stop or region when the content fits", () => {
    size(280, 286);
    const { container } = render(<ScrollRegion label="Fits"><p>x</p></ScrollRegion>);
    expect(screen.queryByRole("region")).toBeNull();
    expect((container.firstElementChild as HTMLElement).hasAttribute("tabindex")).toBe(false);
  });
});
