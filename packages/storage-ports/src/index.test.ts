import { describe, it, expect } from "vitest";
import { InMemoryKeyValueStore } from "./index.js";
describe("storage port", () => {
  it("isolates namespaces", async () => {
    const s = new InMemoryKeyValueStore();
    await s.put("tenant-a", "k", "a");
    expect(await s.get("tenant-b", "k")).toBeUndefined();
  });
});
