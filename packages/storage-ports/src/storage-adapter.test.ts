import { describe, expect, it } from "vitest";
import type { AuditEvent, AuditSinkPort, TenantContext } from "@niop/core-contracts";
import {
  InMemoryManagedIdempotencyStore,
  InMemoryStorageAdapter,
  StorageError,
  assertRequiredStorageCapabilities,
  assertStorageAdapterForRuntimeMode,
  computeCanonicalStorageDigest,
  type StorageAdapter,
  type TenantBoundRecord,
} from "./index.js";
import {
  createTenantScopeAuthority,
  resolveAuthoritativeTenantScope,
} from "./authority-internals.js";

interface SampleOrder extends TenantBoundRecord {
  readonly kind: string;
  readonly status: string;
  readonly amount: number;
  readonly notes?: readonly string[];
}

const testTenantAuthority = createTenantScopeAuthority({
  authorityName: "isolated-test-storage-authority",
  verify: (raw) => raw as TenantContext,
});

function makeScope(tenantId: string, actorId = `actor-${tenantId}`, correlationId = `corr-${tenantId}`) {
  const ctx: TenantContext = {
    tenantId,
    actorId,
    roles: ["operator"],
    channel: "web",
    correlationId,
  };
  return testTenantAuthority.issueScope(ctx);
}

function deferred<T = void>() {
  let resolve!: (value: T | PromiseLike<T>) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

describe("M1-09 Storage Abstraction, Tenant Isolation & Ephemeral Persistence", () => {
  it("reports truthful ephemeral capabilities and fails closed in production mode (STO-004)", async () => {
    const adapter = new InMemoryStorageAdapter({ acceptedAuthority: testTenantAuthority });
    expect(adapter.capabilities.durability).toBe("ephemeral");
    expect(adapter.capabilities.processLocal).toBe(true);
    expect(adapter.capabilities.sharedAcrossInstances).toBe(false);
    expect(adapter.capabilities.crossProcessCoordination).toBe(false);
    expect(adapter.capabilities.distributedLocking).toBe(false);
    expect(adapter.capabilities.durableTaskScheduling).toBe(false);
    expect(adapter.capabilities.atomicCompareAndSwap).toBe(true);
    expect(adapter.capabilities.transactions).toBe("multi_record");
    expect(adapter.capabilities.limitations.length).toBeGreaterThanOrEqual(3);

    const health = await adapter.health();
    expect(health.healthy).toBe(true);
    expect(health.durability).toBe("ephemeral");
    expect(health.sharedAcrossInstances).toBe(false);

    // Production mode must reject ephemeral adapter with zero silent fallback
    expect(() =>
      assertStorageAdapterForRuntimeMode(adapter, { nodeEnv: "production" })
    ).toThrowError(StorageError);

    try {
      assertStorageAdapterForRuntimeMode(adapter, { nodeEnv: "production" });
    } catch (err) {
      expect(err).toBeInstanceOf(StorageError);
      expect((err as StorageError).code).toBe("unsupported_capability");
      expect((err as StorageError).reason).toBe("ephemeral_storage_forbidden_in_production");
    }

    // Production mode fails closed when no adapter is provided
    expect(() =>
      assertStorageAdapterForRuntimeMode(undefined, { nodeEnv: "production" })
    ).toThrowError(StorageError);

    // Capability matrix rejects unfulfilled distributed/durable requirements
    expect(() =>
      assertRequiredStorageCapabilities(adapter.capabilities, { durability: "durable" })
    ).toThrowError(/durable_storage_required/);
    expect(() =>
      assertRequiredStorageCapabilities(adapter.capabilities, { distributedLocking: true })
    ).toThrowError(/distributed_locking_required/);

    // Explicit non-production mode or explicit durable+shared adapter succeeds
    assertStorageAdapterForRuntimeMode(adapter, { nodeEnv: "development" });
    const durableMock: Pick<StorageAdapter, "capabilities"> = {
      capabilities: {
        durability: "durable",
        sharedAcrossInstances: true,
        transactions: "multi_record",
        atomicCompareAndSwap: true,
        processLocal: false,
        queryFiltering: true,
        idempotency: true,
        crossProcessCoordination: true,
        distributedLocking: true,
        backgroundExecution: false,
        durableTaskScheduling: false,
        taskCancellation: false,
        gracefulShutdown: true,
        processLocalGuaranteesOnly: false,
        limitations: [],
      },
    };
    assertStorageAdapterForRuntimeMode(durableMock, { nodeEnv: "production" });

    await adapter.dispose();
  });

  it("enforces explicit initialize/dispose lifecycle transitions and clean data cleanup", async () => {
    const adapter = new InMemoryStorageAdapter({
      acceptedAuthority: testTenantAuthority,
      autoInitialize: false,
    });
    expect(adapter.lifecycleState).toBe("uninitialized");

    const repo = adapter.getRepository<SampleOrder>("orders");
    const scope = makeScope("tenant-alpha");

    await expect(repo.get(scope, "ord-1")).rejects.toMatchObject({
      code: "adapter_not_initialized",
    });

    await adapter.initialize();
    expect(adapter.lifecycleState).toBe("ready");

    await repo.create(scope, {
      id: "ord-1",
      tenantId: "tenant-alpha",
      version: 1,
      kind: "purchase",
      status: "open",
      amount: 100,
    });
    expect(await repo.get(scope, "ord-1")).toMatchObject({ id: "ord-1", version: 1 });

    await adapter.dispose();
    expect(adapter.lifecycleState).toBe("disposed");

    const postDisposeHealth = await adapter.health();
    expect(postDisposeHealth.healthy).toBe(false);

    await expect(repo.get(scope, "ord-1")).rejects.toMatchObject({
      code: "adapter_disposed",
    });
    await expect(adapter.initialize()).rejects.toMatchObject({
      code: "adapter_disposed",
    });
  });

  it("supports full repository CRUD, filtering, cursor pagination, and immutable snapshots", async () => {
    let nowMs = 1_700_000_000_000;
    const auditEvents: AuditEvent[] = [];
    const auditSink: AuditSinkPort = {
      async record(event) {
        auditEvents.push(event);
      },
    };

    const adapter = new InMemoryStorageAdapter({
      acceptedAuthority: testTenantAuthority,
      nowMsProvider: () => nowMs,
      auditSink,
    });
    const scope = makeScope("tenant-crud");
    const repo = adapter.getRepository<SampleOrder>("orders");

    await repo.create(scope, {
      id: "ord-a",
      tenantId: "tenant-crud",
      version: 1,
      kind: "hardware",
      status: "open",
      amount: 20,
      notes: ["initial"],
    });
    await repo.create(scope, {
      id: "ord-b",
      tenantId: "tenant-crud",
      version: 1,
      kind: "software",
      status: "closed",
      amount: 50,
    });
    await repo.create(scope, {
      id: "ord-c",
      tenantId: "tenant-crud",
      version: 1,
      kind: "hardware",
      status: "open",
      amount: 90,
    });

    const got = await repo.get(scope, "ord-a");
    expect(got).toBeDefined();
    expect(Object.isFrozen(got)).toBe(true);
    expect(Object.isFrozen(got!.notes)).toBe(true);
    expect(() => {
      (got as { status: string }).status = "tampered";
    }).toThrow();

    // Update with optimistic concurrency version bump
    nowMs += 500;
    const updated = await repo.update(
      scope,
      {
        ...got!,
        status: "approved",
      },
      1
    );
    expect(updated.version).toBe(2);
    expect(updated.status).toBe("approved");

    // Wrong expectedVersion rejects with version_conflict
    await expect(
      repo.update(scope, { ...updated, status: "stale" }, 1)
    ).rejects.toMatchObject({ code: "version_conflict" });

    // Query with attribute equality and cursor pagination
    const page1 = await repo.query(scope, {
      equals: { kind: "hardware" },
      limit: 1,
    });
    expect(page1.items.map((x) => x.id)).toEqual(["ord-a"]);
    expect(page1.nextCursor).toBe("ord-a");

    const page2 = await repo.query(scope, {
      equals: { kind: "hardware" },
      cursor: page1.nextCursor,
      limit: 10,
    });
    expect(page2.items.map((x) => x.id)).toEqual(["ord-c"]);
    expect(page2.nextCursor).toBeUndefined();

    // Delete with expectedVersion
    await expect(repo.delete(scope, "ord-a", 1)).rejects.toMatchObject({
      code: "version_conflict",
    });
    await repo.delete(scope, "ord-a", 2);
    expect(await repo.get(scope, "ord-a")).toBeUndefined();

    expect(auditEvents.length).toBeGreaterThanOrEqual(3);
    expect(auditEvents[0]?.tenantId).toBe("tenant-crud");
  });

  it("blocks cross-tenant access, caller tenant overrides, and forged scopes", async () => {
    const adapter = new InMemoryStorageAdapter({ acceptedAuthority: testTenantAuthority });
    const repo = adapter.getRepository<SampleOrder>("orders");
    const tenantA = makeScope("tenant-A", "alice");
    const tenantB = makeScope("tenant-B", "bob");

    // Plain forged object implementing TenantScope must fail closed unconditionally by default
    const forgedScope = { tenantId: "tenant-A" };
    await expect(repo.get(forgedScope as never, "x")).rejects.toMatchObject({
      code: "invalid_tenant_context",
    });
    expect(() =>
      resolveAuthoritativeTenantScope(forgedScope, { acceptedAuthority: testTenantAuthority })
    ).toThrowError(StorageError);

    // Mutated sealed handle or mismatched tenant fails closed
    expect(() =>
      resolveAuthoritativeTenantScope(
        { ...tenantA, tenantId: "tenant-B" },
        { acceptedAuthority: testTenantAuthority }
      )
    ).toThrowError(StorageError);

    // Tenant A stores a record
    const boundA = adapter.forTenant<SampleOrder>("orders", tenantA);
    const boundB = adapter.forTenant<SampleOrder>("orders", tenantB);

    await boundA.create({
      id: "shared-id",
      tenantId: "tenant-A",
      version: 1,
      kind: "invoice",
      status: "open",
      amount: 100,
    });

    // Record payload claiming a different tenantId than authenticated scope is rejected
    await expect(
      boundA.create({
        id: "spoofed-id",
        tenantId: "tenant-B",
        version: 1,
        kind: "invoice",
        status: "open",
        amount: 999,
      })
    ).rejects.toMatchObject({ code: "tenant_scope_mismatch" });

    // Tenant B cannot read, list, update, compareAndUpdate, or delete Tenant A's record
    expect(await boundB.get("shared-id")).toBeUndefined();
    const listB = await boundB.list();
    expect(listB.items).toHaveLength(0);

    await expect(
      boundB.update(
        {
          id: "shared-id",
          tenantId: "tenant-B",
          version: 1,
          kind: "invoice",
          status: "hacked",
          amount: 1,
        },
        1
      )
    ).rejects.toMatchObject({ code: "not_found" });

    await expect(boundB.delete("shared-id", 1)).rejects.toMatchObject({
      code: "not_found",
    });

    // Cross-tenant object storage and tenant-scoped queue/outbox protections
    await adapter.objects.put(tenantA, "reports/q4.json", {
      contentType: "application/json",
      contentSha256: computeCanonicalStorageDigest("123"),
      body: new Uint8Array([1, 2, 3]),
    });
    expect(await adapter.objects.get(tenantB, "reports/q4.json")).toBeUndefined();
    await adapter.objects.delete(tenantB, "reports/q4.json");
    expect(await adapter.objects.get(tenantA, "reports/q4.json")).toBeDefined();

    await expect(
      adapter.queue.enqueue(tenantA, {
        topic: "jobs",
        payload: { secret: "should-reject" },
        correlationId: "corr-q",
      })
    ).rejects.toMatchObject({ code: "secret_payload_forbidden" });

    const msg = await adapter.queue.enqueue(tenantA, {
      topic: "jobs",
      payload: { task: "reindex", ref: "A1" },
      correlationId: "corr-q",
    });
    expect(msg.tenantId).toBe("tenant-A");
    await expect(adapter.queue.ack(tenantB, msg.messageId)).rejects.toMatchObject({
      code: "tenant_scope_mismatch",
    });
    await adapter.queue.nack(tenantA, msg.messageId, true);
    await adapter.queue.ack(tenantA, msg.messageId);

    // Outbox lifecycle & secret redaction/rejection
    await expect(
      adapter.outbox.append(tenantA, {
        eventType: "order.created",
        aggregateType: "order",
        aggregateId: "ord-a",
        correlationId: "corr-outbox",
        payloadJson: JSON.stringify({ apiKey: "secret-key-rejected" }),
      })
    ).rejects.toMatchObject({ code: "secret_payload_forbidden" });

    const outboxEvent = await adapter.outbox.append(tenantA, {
      eventType: "order.created",
      aggregateType: "order",
      aggregateId: "ord-a",
      correlationId: "corr-outbox",
      payloadJson: JSON.stringify({ orderId: "ord-a" }),
    });
    expect(await adapter.outbox.claimPending(tenantB, 10)).toHaveLength(0);
    const pendingOutbox = await adapter.outbox.claimPending(tenantA, 10);
    expect(pendingOutbox.map((e) => e.id)).toContain(outboxEvent.id);
    await adapter.outbox.markDispatched(tenantA, outboxEvent.id);
    expect((await adapter.outbox.claimPending(tenantA, 10)).map((e) => e.id)).not.toContain(outboxEvent.id);
  });

  it("prevents lost updates under concurrent writes and rolls back failed transactions atomically", async () => {
    const adapter = new InMemoryStorageAdapter({ acceptedAuthority: testTenantAuthority });
    const scope = makeScope("tenant-conc");
    const repo = adapter.forTenant<SampleOrder>("orders", scope);

    // Concurrent creates for same ID: exactly one wins
    const createResults = await Promise.allSettled([
      repo.create({
        id: "race-create",
        tenantId: "tenant-conc",
        version: 1,
        kind: "license",
        status: "new",
        amount: 10,
      }),
      repo.create({
        id: "race-create",
        tenantId: "tenant-conc",
        version: 1,
        kind: "license",
        status: "duplicate",
        amount: 20,
      }),
    ]);
    const fulfilledCreates = createResults.filter((r) => r.status === "fulfilled");
    const rejectedCreates = createResults.filter((r) => r.status === "rejected");
    expect(fulfilledCreates).toHaveLength(1);
    expect(rejectedCreates).toHaveLength(1);
    expect((rejectedCreates[0] as PromiseRejectedResult).reason).toMatchObject({
      code: "duplicate_id",
    });

    // Concurrent updates at version 1 using async barrier: only one succeeds, second sees version_conflict
    const enterGate = deferred<void>();
    const releaseGate = deferred<void>();
    let updaterEntered = 0;

    const first = repo.compareAndUpdate("race-create", 1, async (cur) => {
      updaterEntered += 1;
      if (updaterEntered === 1) {
        enterGate.resolve();
      }
      await releaseGate.promise;
      return { ...cur, amount: cur.amount + 50 };
    });

    await enterGate.promise;
    const second = repo.update(
      {
        id: "race-create",
        tenantId: "tenant-conc",
        version: 1,
        kind: "license",
        status: "new",
        amount: 99,
      },
      1
    );
    releaseGate.resolve();

    const [r1, r2] = await Promise.allSettled([first, second]);
    expect(r1.status).toBe("fulfilled");
    expect(r2.status).toBe("rejected");
    expect((r2 as PromiseRejectedResult).reason).toMatchObject({
      code: "version_conflict",
    });

    // Transaction rollback restores pre-transaction snapshot across repositories
    await expect(
      adapter.runInTransaction(async (tx) => {
        const txRepo = tx!.forTenant<SampleOrder>("orders", scope);
        await txRepo.create({
          id: "tx-ephemeral-item",
          tenantId: "tenant-conc",
          version: 1,
          kind: "temp",
          status: "draft",
          amount: 5,
        });
        await txRepo.update(
          {
            id: "race-create",
            tenantId: "tenant-conc",
            version: 2,
            kind: "license",
            status: "mutated-inside-tx",
            amount: 500,
          },
          2
        );
        throw new Error("simulated_abort");
      })
    ).rejects.toThrowError("simulated_abort");

    expect(await repo.get("tx-ephemeral-item")).toBeUndefined();
    const afterAbort = await repo.get("race-create");
    expect(afterAbort?.amount).toBe(60);
    expect(afterAbort?.version).toBe(2);
  });

  it("enforces deterministic idempotency state machine with TTL expiry, conflict detection & concurrency", async () => {
    let nowMs = 10_000;
    const store = new InMemoryManagedIdempotencyStore(() => nowMs);
    const digestA = computeCanonicalStorageDigest({ action: "create", total: 10 });
    const digestB = computeCanonicalStorageDigest({ action: "create", total: 999 });

    // Initial reservation
    const first = await store.reserveWithTtl({
      tenantId: "tenant-1",
      operationId: "orders.create",
      key: "idem-1",
      inputDigest: digestA,
      ttlMs: 1_000,
    });
    expect(first).toBe("reserved");

    // Duplicate while in progress
    const inFlightDup = await store.reserve({
      tenantId: "tenant-1",
      operationId: "orders.create",
      key: "idem-1",
      inputDigest: digestA,
    });
    expect(inFlightDup).toBe("already_reserved");

    // Mismatched digest triggers conflict
    const mismatch = await store.reserve({
      tenantId: "tenant-1",
      operationId: "orders.create",
      key: "idem-1",
      inputDigest: digestB,
    });
    expect(mismatch).toBe("conflict");

    // Tenant isolation: another tenant with same key gets fresh reservation
    const otherTenant = await store.reserve({
      tenantId: "tenant-2",
      operationId: "orders.create",
      key: "idem-1",
      inputDigest: digestB,
    });
    expect(otherTenant).toBe("reserved");

    // Non-retryable failure blocks re-reservation until TTL expires
    await store.fail(
      {
        tenantId: "tenant-1",
        operationId: "orders.create",
        key: "idem-1",
        inputDigest: digestA,
      },
      "validation_error",
      false
    );
    expect(
      await store.reserve({
        tenantId: "tenant-1",
        operationId: "orders.create",
        key: "idem-1",
        inputDigest: digestA,
      })
    ).toBe("conflict");
    expect(await store.lookup("tenant-1", "orders.create", "idem-1")).toMatchObject({
      status: "failed",
      failureCode: "validation_error",
      retryable: false,
    });

    // Advance injected clock past TTL -> entry expires and can be re-reserved
    nowMs += 1_500;
    const afterExpiry = await store.reserveWithTtl({
      tenantId: "tenant-1",
      operationId: "orders.create",
      key: "idem-1",
      inputDigest: digestA,
      ttlMs: 5_000,
    });
    expect(afterExpiry).toBe("reserved");

    // Complete -> returns cached resultRef on replay
    await store.complete(
      {
        tenantId: "tenant-1",
        operationId: "orders.create",
        key: "idem-1",
        inputDigest: digestA,
      },
      "ord-77"
    );
    const replay = await store.reserve({
      tenantId: "tenant-1",
      operationId: "orders.create",
      key: "idem-1",
      inputDigest: digestA,
    });
    expect(replay).toBe("already_completed");
    expect(await store.lookup("tenant-1", "orders.create", "idem-1")).toMatchObject({
      status: "completed",
      resultRef: "ord-77",
    });

    // Retryable failure allows re-reservation immediately
    await store.reserve({
      tenantId: "tenant-1",
      operationId: "orders.retry",
      key: "idem-r",
      inputDigest: digestA,
    });
    await store.fail(
      {
        tenantId: "tenant-1",
        operationId: "orders.retry",
        key: "idem-r",
        inputDigest: digestA,
      },
      "transient_timeout",
      true
    );
    const retried = await store.reserve({
      tenantId: "tenant-1",
      operationId: "orders.retry",
      key: "idem-r",
      inputDigest: digestA,
    });
    expect(retried).toBe("reserved");
  });
});
