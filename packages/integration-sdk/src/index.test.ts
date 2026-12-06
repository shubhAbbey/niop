import { describe, it, expect } from "vitest";
import type { IntegrationAdapter } from "./index.js";
describe("integration adapter contract", () => {
  it("requires provider identity and capability declaration", () => {
    const adapter: Pick<IntegrationAdapter, "providerId" | "capabilities"> = { providerId:"mock", capabilities:[] };
    expect(adapter.providerId).toBe("mock");
  });
});
