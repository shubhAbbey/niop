import { describe, it, expect } from "vitest";
import {
  InMemoryKeyValueStore,
  assertNonEmptyTenantScope,
  type TenantScopedRepository,
  type VersionedRecord,
  type IdempotencyStore,
  type TransactionManager,
  type ObjectStoragePort,
  type OutboxStore,
  type QueuePort,
  type StorageAdapter,
} from "./index.js";

interface SampleRecord extends VersionedRecord {
  readonly label: string;
}

describe("storage port", () => {
  it("isolates namespaces and declares explicit ephemeral capabilities", async () => {
    const s = new InMemoryKeyValueStore();
    expect(s.capabilities.durability).toBe("ephemeral");
    expect(s.capabilities.sharedAcrossInstances).toBe(false);

    await s.put("tenant-a", "k", "a");
    expect(await s.get("tenant-b", "k")).toBeUndefined();
    expect(await s.get("tenant-a", "k")).toBe("a");

    s.clear();
    expect(await s.get("tenant-a", "k")).toBeUndefined();
  });

  it("rejects empty namespace, key, or tenant scope", async () => {
    const s = new InMemoryKeyValueStore();
    await expect(s.put("", "k", "v")).rejects.toThrow("namespace_required");
    await expect(s.get("tenant-a", "  ")).rejects.toThrow("key_required");
    expect(() => assertNonEmptyTenantScope({ tenantId: "" })).toThrow("tenant_scope_required");
    expect(() => assertNonEmptyTenantScope({ tenantId: "tenant-a" })).not.toThrow();
  });

  it("exposes compile-time contracts for repository, idempotency, transaction, object, outbox, and queue ports", () => {
    const repoPort: TenantScopedRepository<SampleRecord> | undefined = undefined;
    const idempotencyPort: IdempotencyStore | undefined = undefined;
    const txManager: TransactionManager | undefined = undefined;
    const objectPort: ObjectStoragePort | undefined = undefined;
    const outboxPort: OutboxStore | undefined = undefined;
    const queuePort: QueuePort | undefined = undefined;
    const adapterPort: StorageAdapter | undefined = undefined;

    expect([
      repoPort,
      idempotencyPort,
      txManager,
      objectPort,
      outboxPort,
      queuePort,
      adapterPort,
    ]).toEqual([undefined, undefined, undefined, undefined, undefined, undefined, undefined]);
  });
});
