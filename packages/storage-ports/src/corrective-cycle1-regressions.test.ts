import { describe, expect, it } from "vitest";
import type { AuditEvent, AuditSinkPort, TenantContext } from "@niop/core-contracts";
import {
  InMemoryBackgroundExecutor,
  InMemoryStorageAdapter,
  StorageError,
  assertBackgroundExecutorForRuntimeMode,
  assertStorageAdapterForRuntimeMode,
  computeCanonicalStorageDigest,
  createEphemeralBackgroundCapabilities,
  createEphemeralStorageCapabilities,
  type StorageAdapter,
  type SystemWorkerIdentity,
  type TenantBoundRecord,
  type TrustedTenantScope,
} from "./index.js";
import {
  createSystemWorkerAuthority,
  createTenantScopeAuthority,
  resolveAuthoritativeTenantScope,
} from "./authority-internals.js";

interface TestRecord extends TenantBoundRecord {
  readonly label: string;
  readonly counter: number;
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

function createIsolatedTestAuthority(allowedActors: Readonly<Record<string, string>> = {
  "alice": "tenant-A",
  "bob": "tenant-B",
  "admin-a": "tenant-A",
}) {
  return createTenantScopeAuthority({
    authorityName: "test-server-session-authority",
    verify(candidate: unknown): TenantContext | undefined {
      if (!candidate || typeof candidate !== "object") {
        return undefined;
      }
      const rec = candidate as Record<string, unknown>;
      if (typeof rec.actorId !== "string" || typeof rec.tenantId !== "string") {
        return undefined;
      }
      if (allowedActors[rec.actorId] !== rec.tenantId) {
        return undefined;
      }
      return {
        tenantId: rec.tenantId,
        actorId: rec.actorId,
        roles: ["operator"],
        channel: "web",
        correlationId:
          typeof rec.correlationId === "string" && rec.correlationId.trim()
            ? rec.correlationId
            : `corr-${rec.actorId}`,
      };
    },
  });
}

describe("M1-09 Corrective Cycle 1 — Workstream A: Trusted Tenant Scope Authenticity (Tests A-L)", () => {
  it("rejects self-minted objects, missing verifiers, failed verification, and untrusted authorities (A, B, C, G, H, I, J)", async () => {
    // B. Calling authority factory without an authoritative verifier or constructing adapter without authority fails closed
    expect(() =>
      createTenantScopeAuthority({
        authorityName: "bad",
        verify: undefined as never,
      })
    ).toThrowError(StorageError);

    expect(() => new InMemoryStorageAdapter({} as never)).toThrowError(StorageError);

    // A & C. Arbitrary caller-created object / rejected identity cannot mint trusted scope
    const auth = createIsolatedTestAuthority({ alice: "tenant-A" });
    expect(() =>
      auth.issueScope({
        tenantId: "tenant-B",
        actorId: "alice", // alice does NOT belong to tenant-B
        roles: ["operator"],
        channel: "web",
        correlationId: "c2",
      })
    ).toThrowError(StorageError);

    const rejectingAuth = createTenantScopeAuthority({
      authorityName: "rejecting-auth",
      verify: () => undefined,
    });
    expect(() =>
      rejectingAuth.issueScope({ tenantId: "tenant-A", actorId: "mallory" })
    ).toThrowError(StorageError);

    // G & H & I & J. Adapter unconditionally requires trusted WeakMap-sealed scopes cleanly
    const defaultAdapter = new InMemoryStorageAdapter({ acceptedAuthority: auth });
    const defaultRepo = defaultAdapter.getRepository<TestRecord>("items");
    const plainObject = { tenantId: "tenant-A" };
    const forgedCompatible = {
      tenantId: "tenant-A",
      actorId: "alice",
      correlationId: "c-forged",
    };

    await expect(defaultRepo.get(plainObject as never, "id-1")).rejects.toMatchObject({
      code: "invalid_tenant_context",
    });
    await expect(defaultRepo.get(forgedCompatible as never, "id-1")).rejects.toMatchObject({
      code: "invalid_tenant_context",
    });
    await expect(defaultRepo.get(undefined as never, "id-1")).rejects.toMatchObject({
      code: "invalid_tenant_context",
    });

    // Separate authority scope rejected by adapter bound to a different acceptedAuthority
    const otherAuth = createTenantScopeAuthority({
      authorityName: "rogue-authority",
      verify: (x) => x as TenantContext,
    });
    const rogueScope = otherAuth.issueScope({
      tenantId: "tenant-A",
      actorId: "alice",
      roles: [],
      channel: "web",
      correlationId: "rogue",
    });
    const boundAdapter = new InMemoryStorageAdapter({ acceptedAuthority: auth });
    await expect(boundAdapter.getRepository<TestRecord>("items").get(rogueScope, "id-1")).rejects.toMatchObject({
      code: "invalid_tenant_context",
      reason: "untrusted_scope_authority",
    });
  });

  it("enforces strict tenant ownership and concurrent scope binding across public APIs (D, E, F, K, L)", async () => {
    const auth = createIsolatedTestAuthority();
    const adapter = new InMemoryStorageAdapter({ acceptedAuthority: auth });
    const scopeA = auth.issueScope({ tenantId: "tenant-A", actorId: "alice" });
    const scopeB = auth.issueScope({ tenantId: "tenant-B", actorId: "bob" });

    const repoA = adapter.forTenant<TestRecord>("records", scopeA);
    const repoB = adapter.forTenant<TestRecord>("records", scopeB);
    const rawRepo = adapter.getRepository<TestRecord>("records");

    // D. Verified tenant can create and read own records
    await repoA.create({
      id: "doc-1",
      tenantId: "tenant-A",
      version: 1,
      label: "alpha",
      counter: 1,
    });
    expect(await repoA.get("doc-1")).toMatchObject({ id: "doc-1", label: "alpha" });

    // E, F, K. Tenant B cannot read, query, update, compareAndUpdate, or delete Tenant A's record
    expect(await repoB.get("doc-1")).toBeUndefined();
    expect((await repoB.query({ ids: ["doc-1"] })).items).toHaveLength(0);
    await expect(
      repoB.update(
        { id: "doc-1", tenantId: "tenant-B", version: 1, label: "hijacked", counter: 99 },
        1
      )
    ).rejects.toMatchObject({ code: "not_found" });
    await expect(repoB.compareAndUpdate("doc-1", 1, (x) => x)).rejects.toMatchObject({
      code: "not_found",
    });
    await expect(repoB.delete("doc-1", 1)).rejects.toMatchObject({ code: "not_found" });
    await expect(rawRepo.get(scopeB, "doc-1")).resolves.toBeUndefined();

    // L. Concurrent operations retain isolated scopes and cloned scope with tampered tenantId fails closed
    const tampered = { ...scopeA, tenantId: "tenant-B" } as unknown as TrustedTenantScope;
    await expect(
      Promise.all([
        repoA.compareAndUpdate("doc-1", 1, (cur) => ({ ...cur, counter: cur.counter + 1 })),
        rawRepo.get(tampered, "doc-1"),
      ])
    ).rejects.toMatchObject({ code: "invalid_tenant_context" });

    expect(await repoA.get("doc-1")).toMatchObject({ counter: 2, version: 2 });
    expect(() => resolveAuthoritativeTenantScope(scopeA, { acceptedAuthority: auth })).not.toThrow();
  });
});

describe("M1-09 Corrective Cycle 1 — Workstream B: Transaction Isolation & Atomicity (Tests A-N)", () => {
  it("prevents dirty reads and preserves ordinary concurrent writes across transaction rollback (A, B, D, E, I, J)", async () => {
    const auth = createIsolatedTestAuthority();
    const adapter = new InMemoryStorageAdapter({ acceptedAuthority: auth });
    const scopeA = auth.issueScope({ tenantId: "tenant-A", actorId: "alice" });
    const repo = adapter.forTenant<TestRecord>("items", scopeA);

    await repo.create({
      id: "A",
      tenantId: "tenant-A",
      version: 1,
      label: "committed-initial",
      counter: 1,
    });
    await repo.create({
      id: "D",
      tenantId: "tenant-A",
      version: 1,
      label: "will-be-deleted-concurrently",
      counter: 1,
    });

    const txModified = deferred<void>();
    const releaseTxRollback = deferred<void>();

    const txPromise = adapter
      .runInTransaction(async (tx) => {
        const txRepo = tx!.forTenant<TestRecord>("items", scopeA);
        await txRepo.update(
          { id: "A", tenantId: "tenant-A", version: 1, label: "uncommitted-tx-dirty", counter: 99 },
          1
        );
        await txRepo.create({
          id: "TX-ONLY",
          tenantId: "tenant-A",
          version: 1,
          label: "must-not-leak-or-persist",
          counter: 7,
        });
        txModified.resolve();
        await releaseTxRollback.promise;
        throw new Error("rollback_now");
      })
      .catch((err) => err);

    await txModified.promise;

    // B. Ordinary reader does NOT observe dirty transactional changes or uncommitted creates
    expect(await repo.get("A")).toMatchObject({ label: "committed-initial", counter: 1, version: 1 });
    expect(await repo.get("TX-ONLY")).toBeUndefined();

    // A, E. Ordinary writer creates B while tx is open
    await repo.create({
      id: "B",
      tenantId: "tenant-A",
      version: 1,
      label: "ordinary-create-b",
      counter: 5,
    });
    // D. Ordinary deleter removes D while tx is open
    await repo.delete("D", 1);

    releaseTxRollback.resolve();
    const txErr = await txPromise;
    expect(txErr).toBeInstanceOf(Error);

    // I, J. Failed transaction leaves zero partial writes and NEVER erases concurrent ordinary B or restores D
    expect(await repo.get("A")).toMatchObject({ label: "committed-initial", counter: 1, version: 1 });
    expect(await repo.get("B")).toMatchObject({ label: "ordinary-create-b", counter: 5, version: 1 });
    expect(await repo.get("D")).toBeUndefined();
    expect(await repo.get("TX-ONLY")).toBeUndefined();
  });

  it("enforces OCC conflicts on concurrent tx/ordinary races, atomic multi-record commits, and rejects nested tx (C, F, G, H, K, L, M, N)", async () => {
    const auth = createIsolatedTestAuthority();
    const adapter = new InMemoryStorageAdapter({ acceptedAuthority: auth });
    const scopeA = auth.issueScope({ tenantId: "tenant-A", actorId: "alice" });
    const scopeB = auth.issueScope({ tenantId: "tenant-B", actorId: "bob" });
    const repoA = adapter.forTenant<TestRecord>("items", scopeA);
    const repoB = adapter.forTenant<TestRecord>("items", scopeB);

    await repoA.create({ id: "rec-shared", tenantId: "tenant-A", version: 1, label: "v1", counter: 1 });
    await repoA.create({ id: "rec-1", tenantId: "tenant-A", version: 1, label: "v1", counter: 10 });
    await repoB.create({ id: "rec-b", tenantId: "tenant-B", version: 1, label: "b1", counter: 20 });

    // C & K. Ordinary update wins race against open transaction updating rec-shared
    const txReady = deferred<void>();
    const txContinue = deferred<void>();
    const racingTx = adapter.runInTransaction(async (tx) => {
      const txRepo = tx!.forTenant<TestRecord>("items", scopeA);
      await txRepo.update(
        { id: "rec-shared", tenantId: "tenant-A", version: 1, label: "from-tx", counter: 50 },
        1
      );
      txReady.resolve();
      await txContinue.promise;
    });

    await txReady.promise;
    await repoA.update(
      { id: "rec-shared", tenantId: "tenant-A", version: 1, label: "ordinary-winner", counter: 2 },
      1
    );
    txContinue.resolve();
    await expect(racingTx).rejects.toMatchObject({ code: "version_conflict" });
    expect(await repoA.get("rec-shared")).toMatchObject({ label: "ordinary-winner", version: 2 });

    // F. Two concurrent transactions modifying the SAME record: first wins, second gets version_conflict
    const bothStaged = [deferred<void>(), deferred<void>()];
    const releaseBoth = [deferred<void>(), deferred<void>()];
    const txF1 = adapter.runInTransaction(async (tx) => {
      await tx!
        .forTenant<TestRecord>("items", scopeA)
        .update({ id: "rec-1", tenantId: "tenant-A", version: 1, label: "tx1", counter: 11 }, 1);
      bothStaged[0]!.resolve();
      await releaseBoth[0]!.promise;
    });
    const txF2 = adapter.runInTransaction(async (tx) => {
      await tx!
        .forTenant<TestRecord>("items", scopeA)
        .update({ id: "rec-1", tenantId: "tenant-A", version: 1, label: "tx2", counter: 12 }, 1);
      bothStaged[1]!.resolve();
      await releaseBoth[1]!.promise;
    });
    await Promise.all([bothStaged[0]!.promise, bothStaged[1]!.promise]);
    releaseBoth[0]!.resolve();
    releaseBoth[1]!.resolve();
    const resF = await Promise.allSettled([txF1, txF2]);
    expect(resF.filter((r) => r.status === "fulfilled")).toHaveLength(1);
    expect(resF.filter((r) => r.status === "rejected")).toHaveLength(1);

    // G & H & N. Concurrent transactions modifying DIFFERENT records (across tenants) both commit atomically
    await expect(
      Promise.all([
        adapter.runInTransaction(async (tx) => {
          const rA = tx!.forTenant<TestRecord>("items", scopeA);
          await rA.create({ id: "atomic-1", tenantId: "tenant-A", version: 1, label: "a1", counter: 1 });
          await rA.create({ id: "atomic-2", tenantId: "tenant-A", version: 1, label: "a2", counter: 2 });
        }),
        adapter.runInTransaction(async (tx) => {
          const rB = tx!.forTenant<TestRecord>("items", scopeB);
          await rB.update(
            { id: "rec-b", tenantId: "tenant-B", version: 1, label: "b2", counter: 21 },
            1
          );
        }),
      ])
    ).resolves.toBeDefined();

    expect(await repoA.get("atomic-1")).toBeDefined();
    expect(await repoA.get("atomic-2")).toBeDefined();
    expect(await repoB.get("rec-b")).toMatchObject({ label: "b2", version: 2 });

    // L & M. Nested transaction fails closed cleanly without deadlocking and releases locks cleanly
    await expect(
      adapter.runInTransaction(async () => {
        await adapter.runInTransaction(async () => undefined);
      })
    ).rejects.toMatchObject({ code: "transaction_aborted" });

    // Subsequent transaction & ordinary writes succeed cleanly confirming all locks released
    await repoA.create({ id: "post-nested", tenantId: "tenant-A", version: 1, label: "ok", counter: 1 });
    expect(await repoA.get("post-nested")).toBeDefined();
  });
});

describe("M1-09 Corrective Cycle 1 — Workstream C: Outbox & Queue Tenant Isolation (Tests A-M)", () => {
  it("isolates tenant outbox/queue operations, enforces system-worker boundaries, prevents duplicate claims, and emits audits (A-M)", async () => {
    const auth = createIsolatedTestAuthority();
    const workerAuth = createSystemWorkerAuthority({
      workerSystemName: "infra-dispatchers",
      verifyWorker: (raw) => {
        if (!raw || typeof raw !== "object") return undefined;
        const r = raw as Record<string, unknown>;
        if (r.workerId === "worker-1" && r.secretToken === "trusted-boot-token") {
          return {
            workerId: "worker-1",
            roles: ["system_outbox_worker", "system_queue_worker"],
            correlationId: "corr-worker-1",
          } satisfies SystemWorkerIdentity;
        }
        if (r.workerId === "queue-only" && r.secretToken === "trusted-boot-token") {
          return {
            workerId: "queue-only",
            roles: ["system_queue_worker"],
            correlationId: "corr-queue-only",
          } satisfies SystemWorkerIdentity;
        }
        return undefined;
      },
    });

    const auditEvents: AuditEvent[] = [];
    const auditSink: AuditSinkPort = {
      async record(ev) {
        auditEvents.push(ev);
      },
    };

    const adapter = new InMemoryStorageAdapter({
      acceptedAuthority: auth,
      acceptedSystemWorkerAuthority: workerAuth,
      auditSink,
    });
    const scopeA = auth.issueScope({ tenantId: "tenant-A", actorId: "alice" });
    const scopeB = auth.issueScope({ tenantId: "tenant-B", actorId: "bob" });

    // Append outbox events for Tenant A and Tenant B
    const evA = await adapter.outbox.append(scopeA, {
      eventType: "invoice.issued",
      aggregateType: "invoice",
      aggregateId: "inv-a",
      correlationId: "corr-a",
      payloadJson: JSON.stringify({ amount: 100 }),
    });
    const evB = await adapter.outbox.append(scopeB, {
      eventType: "invoice.issued",
      aggregateType: "invoice",
      aggregateId: "inv-b",
      correlationId: "corr-b",
      payloadJson: JSON.stringify({ amount: 200 }),
    });

    // D & E. Missing tenant scope or caller tenant override rejected
    await expect(
      adapter.outbox.append({} as never, {
        eventType: "x",
        aggregateType: "x",
        aggregateId: "1",
        correlationId: "c",
        payloadJson: "{}",
      })
    ).rejects.toMatchObject({ code: "invalid_tenant_context" });
    await expect(
      adapter.outbox.append(scopeA, {
        eventType: "x",
        aggregateType: "x",
        aggregateId: "1",
        correlationId: "c",
        payloadJson: "{}",
        tenantId: "tenant-B",
      } as never)
    ).rejects.toMatchObject({ code: "tenant_scope_mismatch" });

    // A, B, C. Tenant A cannot claim, markDispatched, or markFailed Tenant B's outbox events
    const claimedA = await adapter.outbox.claimPending(scopeA, 10);
    expect(claimedA.map((e) => e.id)).toEqual([evA.id]);
    await expect(adapter.outbox.markDispatched(scopeA, evB.id)).rejects.toMatchObject({
      code: "tenant_scope_mismatch",
    });
    await expect(adapter.outbox.markFailed(scopeA, evB.id, "sabotage")).rejects.toMatchObject({
      code: "tenant_scope_mismatch",
    });

    // K. Concurrent claims cannot return duplicate ownership of remaining evB
    const [c1, c2] = await Promise.all([
      adapter.outbox.claimPending(scopeB, 10),
      adapter.outbox.claimPending(scopeB, 10),
    ]);
    expect(c1.length + c2.length).toBe(1);

    // Retryable failure releases lease so it can be re-claimed cleanly, then dispatched once
    await adapter.outbox.markFailed(scopeB, evB.id, "temporary_503", { retryable: true });
    await adapter.outbox.markDispatched(scopeA, evA.id);
    // Invalid state transition: cannot mark already dispatched event failed or dispatched again
    await expect(adapter.outbox.markDispatched(scopeA, evA.id)).rejects.toMatchObject({
      code: "conflict",
    });

    // F & H. Ordinary tenant scopes or plain forged objects or unauthorized workers cannot obtain system-worker ports
    expect(() => adapter.asSystemWorker(scopeA as never)).toThrowError(StorageError);
    expect(() =>
      adapter.asSystemWorker({ workerId: "worker-1", correlationId: "fake" } as never)
    ).toThrowError(StorageError);
    const queueOnlyWorker = workerAuth.issueHandle({
      workerId: "queue-only",
      secretToken: "trusted-boot-token",
    });
    await expect(adapter.asSystemWorker(queueOnlyWorker).outbox.claimPending(10)).rejects.toMatchObject({
      code: "unauthorized_access",
    });

    // G & M. Authorized system worker can claim remaining pending cross-tenant evB and mark dispatched with tenant+worker audit
    const workerHandle = workerAuth.issueHandle({
      workerId: "worker-1",
      secretToken: "trusted-boot-token",
    });
    const sysPorts = adapter.asSystemWorker(workerHandle);
    const workerClaimed = await sysPorts.outbox.claimPending(10);
    expect(workerClaimed.map((e) => e.id)).toEqual([evB.id]);
    await sysPorts.outbox.markDispatched(evB.id);

    // Queue Model A & Model B: I, J, K, L, M
    await expect(
      adapter.queue.enqueue(scopeA, {
        topic: "jobs",
        payload: { x: 1 },
        correlationId: "c-q",
        tenantId: "tenant-B",
      } as never)
    ).rejects.toMatchObject({ code: "tenant_scope_mismatch" });

    const qMsgA = await adapter.queue.enqueue(scopeA, {
      topic: "jobs",
      payload: { task: "a" },
      correlationId: "c-qa",
    });
    const qMsgB = await adapter.queue.enqueue(scopeB, {
      topic: "jobs",
      payload: { task: "b" },
      correlationId: "c-qb",
    });

    // Tenant A cannot ack or nack Tenant B's queue message
    await expect(adapter.queue.ack(scopeA, qMsgB.messageId)).rejects.toMatchObject({
      code: "tenant_scope_mismatch",
    });
    await expect(adapter.queue.nack(scopeA, qMsgB.messageId, true)).rejects.toMatchObject({
      code: "tenant_scope_mismatch",
    });

    // Concurrent tenant queue claims do not duplicate ownership
    const [qc1, qc2] = await Promise.all([
      adapter.queue.claimPending(scopeA, "jobs", 10),
      adapter.queue.claimPending(scopeA, "jobs", 10),
    ]);
    expect(qc1.length + qc2.length).toBe(1);
    await adapter.queue.ack(scopeA, qMsgA.messageId);

    // Authorized system worker claims and acks Tenant B's queue message
    const sysQueueClaim = await sysPorts.queue.claimPending("jobs", 10);
    expect(sysQueueClaim.map((m) => m.messageId)).toEqual([qMsgB.messageId]);
    await sysPorts.queue.ack(qMsgB.messageId);

    // Verify audit records preserved tenant attribution and worker IDs
    const workerDispatchAudit = auditEvents.find(
      (ev) => ev.action === "outbox.mark_dispatched.worker" && ev.resourceId === evB.id
    );
    expect(workerDispatchAudit).toMatchObject({
      tenantId: "tenant-B",
      actorId: "worker-1",
    });
    const workerQueueAudit = auditEvents.find(
      (ev) => ev.action === "queue.ack.worker" && ev.resourceId === qMsgB.messageId
    );
    expect(workerQueueAudit).toMatchObject({
      tenantId: "tenant-B",
      actorId: "worker-1",
    });
  });
});

describe("M1-09 Corrective Cycle 1 — Workstream D: Background Execution Shutdown State Machine (Tests A-L)", () => {
  it("resolves retryable failures cleanly on shutdown without leaving any task running, handles aborts/retries/repeated shutdown (A-L)", async () => {
    const auth = createIsolatedTestAuthority();
    const scope = auth.issueScope({ tenantId: "tenant-A", actorId: "alice" });
    const auditEvents: AuditEvent[] = [];
    const auditSink: AuditSinkPort = {
      async record(ev) {
        auditEvents.push(ev);
      },
    };

    // A, C, D, F, G, H, I, J, K: Graceful shutdown (`abortRunning: false`) during retryable & non-retryable & completing tasks
    const retryStarted = deferred<void>();
    const releaseRetryAttempt = deferred<void>();
    let retryHandlerCalls = 0;

    const completeStarted = deferred<void>();
    const releaseComplete = deferred<void>();

    const execGraceful = new InMemoryBackgroundExecutor({
      acceptedAuthority: auth,
      maxConcurrent: 2,
      auditSink,
      authorizeExecution: async () => ({ allowed: true, reasonCode: "ok" }),
    });

    execGraceful.registerHandler(
      "retryable.job",
      async () => {
        retryHandlerCalls += 1;
        retryStarted.resolve();
        await releaseRetryAttempt.promise;
        throw new StorageError("validation_failed", "transient_upstream_err");
      },
      { defaultMaxAttempts: 3, retryableErrorCodes: ["validation_failed"] }
    );
    execGraceful.registerHandler("nonretry.job", async () => {
      throw new StorageError("unauthorized_access", "hard_auth_error");
    });
    execGraceful.registerHandler("completing.job", async () => {
      completeStarted.resolve();
      await releaseComplete.promise;
      return { ok: true };
    });

    const retryTask = await execGraceful.submit(scope, {
      taskType: "retryable.job",
      payload: { n: 1 },
      idempotencyKey: "bg-retry-shutdown",
    });
    const completingTask = await execGraceful.submit(scope, {
      taskType: "completing.job",
      payload: { n: 2 },
    });
    // Wait until both running tasks are actively executing inside handlers
    await Promise.all([retryStarted.promise, completeStarted.promise]);

    // Queue a 3rd pending task while maxConcurrent=2 slots are full
    const pendingTask = await execGraceful.submit(scope, {
      taskType: "nonretry.job",
      payload: { n: 3 },
      idempotencyKey: "bg-pending-shutdown",
    });

    // Repeated / concurrent shutdown calls await the exact same shutdown barrier
    const sd1 = execGraceful.shutdown({ abortRunning: false });
    const sd2 = execGraceful.shutdown({ abortRunning: false });

    // G. Submissions after shutdown begins fail closed
    await expect(
      execGraceful.submit(scope, { taskType: "completing.job", payload: { n: 4 } })
    ).rejects.toMatchObject({ code: "adapter_disposed" });

    releaseRetryAttempt.resolve();
    releaseComplete.resolve();
    await Promise.all([sd1, sd2]);

    // CRITICAL INVARIANT: ZERO tasks left running or pending after shutdown!
    const allTasksAfter = await execGraceful.listTasks(scope);
    expect(allTasksAfter.some((t) => t.status === "running" || t.status === "pending")).toBe(false);

    // A & K & L. Retryable failure hit during graceful shutdown transitions deterministically to `failed` (only 1 attempt, never re-looped or left `running`)
    const finalRetry = await execGraceful.getTask(scope, retryTask.taskId);
    expect(finalRetry?.status).toBe("failed");
    expect(finalRetry?.attemptCount).toBe(1);
    expect(finalRetry?.failureReason).toContain("retry_aborted_on_shutdown");
    expect(retryHandlerCalls).toBe(1);

    // D. Graceful running task completed cleanly
    const finalComplete = await execGraceful.getTask(scope, completingTask.taskId);
    expect(finalComplete?.status).toBe("completed");

    // F. Pending task transitioned deterministically to `cancelled`
    const finalPending = await execGraceful.getTask(scope, pendingTask.taskId);
    expect(finalPending?.status).toBe("cancelled");
    expect(finalPending?.cancellationReason).toBe("worker_shutdown_cancelled");

    // B & E: Aborting shutdown (`abortRunning: true`) with retryable error & active cancellation
    const abortStarted = deferred<void>();
    let abortAttemptCount = 0;
    const execAbort = new InMemoryBackgroundExecutor({
      acceptedAuthority: auth,
      authorizeExecution: async () => ({ allowed: true, reasonCode: "ok" }),
    });
    execAbort.registerHandler(
      "abortable.retry.job",
      async (ctx) => {
        abortAttemptCount += 1;
        abortStarted.resolve();
        await new Promise<void>((_, reject) => {
          ctx.signal.addEventListener(
            "abort",
            () => reject(new StorageError("validation_failed", "aborted_transient")),
            { once: true }
          );
        });
      },
      { defaultMaxAttempts: 3, retryableErrorCodes: ["validation_failed"] }
    );

    const abortedTask = await execAbort.submit(scope, {
      taskType: "abortable.retry.job",
      payload: { x: 1 },
      idempotencyKey: "bg-abort-idem",
    });
    await abortStarted.promise;
    await execAbort.shutdown({ abortRunning: true });

    const finalAborted = await execAbort.getTask(scope, abortedTask.taskId);
    expect(finalAborted?.status).toBe("cancelled");
    expect(finalAborted?.cancellationReason).toBe("worker_shutdown_aborted");
    expect(abortAttemptCount).toBe(1);
    expect((await execAbort.listTasks(scope)).some((t) => t.status === "running" || t.status === "pending")).toBe(false);

    // Non-retryable error during graceful shutdown + idempotency consistency
    const freshAfterShutdown = new InMemoryBackgroundExecutor({
      acceptedAuthority: auth,
      idempotencyStore: undefined,
      authorizeExecution: async () => ({ allowed: true, reasonCode: "ok" }),
    });
    freshAfterShutdown.registerHandler("ok.job", async () => ({ done: true }));
    expect(auditEvents.some((e) => e.action === "background_task.failed")).toBe(true);
    await freshAfterShutdown.shutdown();
  });
});

describe("M1-09 Corrective Cycle 1 — Workstream E: Ephemeral Capability Integrity (Tests A-L)", () => {
  it("forbids overriding ephemeral invariants, freezes declarations, rejects contradictions & mutable tampering (A-L)", () => {
    // A-G: Invariant capability keys cannot be overridden at runtime even via casts
    const forbiddenOverrides: Array<[string, Record<string, unknown>]> = [
      ["durability", { durability: "durable" }],
      ["processLocal", { processLocal: false }],
      ["sharedAcrossInstances", { sharedAcrossInstances: true }],
      ["crossProcessCoordination", { crossProcessCoordination: true }],
      ["distributedLocking", { distributedLocking: true }],
      ["durableTaskScheduling", { durableTaskScheduling: true }],
      ["processLocalGuaranteesOnly", { processLocalGuaranteesOnly: false }],
      ["limitations", { limitations: ["forged"] }],
    ];

    for (const [, overrideObj] of forbiddenOverrides) {
      expect(() => createEphemeralStorageCapabilities(overrideObj as never)).toThrowError(
        StorageError
      );
    }
    for (const [, overrideObj] of forbiddenOverrides.slice(0, 6)) {
      expect(() => createEphemeralBackgroundCapabilities(overrideObj as never)).toThrowError(
        StorageError
      );
    }

    // Legitimate configurable capability + additive limitations work cleanly & stay deeply frozen (L)
    const validCaps = createEphemeralStorageCapabilities({
      transactions: "single_record",
      extraLimitations: ["test_limit"],
    });
    expect(Object.isFrozen(validCaps)).toBe(true);
    expect(Object.isFrozen(validCaps.limitations)).toBe(true);
    expect(validCaps.durability).toBe("ephemeral");
    expect(validCaps.sharedAcrossInstances).toBe(false);
    expect(validCaps.limitations).toContain("test_limit");

    const bgCaps = createEphemeralBackgroundCapabilities({ cancellationSupported: true });
    expect(Object.isFrozen(bgCaps)).toBe(true);
    expect(Object.isFrozen(bgCaps.limitations)).toBe(true);

    // G & K: Missing or contradictory capability fields fail closed even in development
    expect(() =>
      assertStorageAdapterForRuntimeMode(
        {
          capabilities: {
            durability: "ephemeral",
            sharedAcrossInstances: true, // contradictory!
            transactions: "multi_record",
            atomicCompareAndSwap: true,
          },
        },
        { nodeEnv: "development" }
      )
    ).toThrowError(StorageError);

    expect(() =>
      assertStorageAdapterForRuntimeMode(
        { capabilities: { durability: "ephemeral" } as never },
        { nodeEnv: "development" }
      )
    ).toThrowError(StorageError);

    // H: Mutable adapter cannot alter its guarantees after validation
    const capAuth = createIsolatedTestAuthority();
    const mutableAdapter: StorageAdapter = {
      capabilities: {
        durability: "ephemeral",
        sharedAcrossInstances: false,
        transactions: "multi_record",
        atomicCompareAndSwap: true,
        processLocal: true,
        queryFiltering: true,
        idempotency: true,
        crossProcessCoordination: false,
        distributedLocking: false,
        backgroundExecution: false,
        durableTaskScheduling: false,
        taskCancellation: false,
        gracefulShutdown: true,
        processLocalGuaranteesOnly: true,
        limitations: ["ephemeral_mock"],
      } as unknown as StorageAdapter["capabilities"],
      repositories: {},
      idempotency: new InMemoryStorageAdapter({ acceptedAuthority: capAuth }).idempotency,
      async health() {
        return { healthy: true, durability: "ephemeral", sharedAcrossInstances: false };
      },
    };
    const verifiedSnapshot = assertStorageAdapterForRuntimeMode(mutableAdapter, {
      nodeEnv: "development",
    });
    expect(Object.isFrozen(verifiedSnapshot)).toBe(true);
    (mutableAdapter.capabilities as { durability: string }).durability = "durable";
    expect(verifiedSnapshot.durability).toBe("ephemeral");
    expect(() =>
      assertStorageAdapterForRuntimeMode(mutableAdapter, { nodeEnv: "development" })
    ).toThrowError(/adapter_capabilities_mutated_after_validation|inconsistent_ephemeral_storage_capabilities/);

    // I & J: Production mode rejects ephemeral adapters; dev mode accepts valid ephemeral adapter
    const memAdapter = new InMemoryStorageAdapter({ acceptedAuthority: capAuth });
    expect(() =>
      assertStorageAdapterForRuntimeMode(memAdapter, { nodeEnv: "production" })
    ).toThrowError(/ephemeral_storage_forbidden_in_production/);
    expect(assertStorageAdapterForRuntimeMode(memAdapter, { nodeEnv: "development" }).durability).toBe(
      "ephemeral"
    );

    const exec = new InMemoryBackgroundExecutor({
      acceptedAuthority: capAuth,
      authorizeExecution: async () => ({ allowed: true, reasonCode: "ok" }),
    });
    expect(() =>
      assertBackgroundExecutorForRuntimeMode(exec, { nodeEnv: "production" })
    ).toThrowError(/ephemeral_background_execution_forbidden_in_production/);
    expect(assertBackgroundExecutorForRuntimeMode(exec, { nodeEnv: "test" }).processLocal).toBe(true);
  });
});

describe("M1-09 Corrective Cycle 1 — Cross-Workstream Integration Regressions (1-8)", () => {
  it("coordinates transactional outbox/queue atomicity, shared background idempotency cleanup, and disposal ordering", async () => {
    const auth = createIsolatedTestAuthority();
    const adapter = new InMemoryStorageAdapter({ acceptedAuthority: auth });
    const scopeA = auth.issueScope({ tenantId: "tenant-A", actorId: "alice" });
    const scopeB = auth.issueScope({ tenantId: "tenant-B", actorId: "bob" });

    // 1 & 2. Rolled-back transaction discards staged outbox & queue items cleanly
    await expect(
      adapter.runInTransaction(async (tx) => {
        await tx!.outbox.append(scopeA, {
          eventType: "tx.aborted",
          aggregateType: "order",
          aggregateId: "ord-tx",
          correlationId: "corr-tx",
          payloadJson: "{}",
        });
        await tx!.queue.enqueue(scopeA, {
          topic: "tx-jobs",
          payload: { ok: true },
          correlationId: "corr-tx",
        });
        await tx!.objects.put(scopeA, "tx/object.txt", {
          contentType: "text/plain",
          contentSha256: computeCanonicalStorageDigest("x"),
          body: new Uint8Array([1, 2]),
        });
        throw new Error("abort_cross_store");
      })
    ).rejects.toThrowError("abort_cross_store");

    expect(await adapter.outbox.claimPending(scopeA, 10)).toHaveLength(0);
    expect(await adapter.queue.claimPending(scopeA, "tx-jobs", 10)).toHaveLength(0);
    expect(await adapter.objects.get(scopeA, "tx/object.txt")).toBeUndefined();

    // 3 & 4 & 6. Background task cancelled by shutdown releases shared InMemoryManagedIdempotencyStore cleanly
    const started = deferred<void>();
    const exec1 = new InMemoryBackgroundExecutor({
      acceptedAuthority: auth,
      idempotencyStore: adapter.idempotency,
      authorizeExecution: async () => ({ allowed: true, reasonCode: "ok" }),
    });
    exec1.registerHandler("idem.job", async (ctx) => {
      started.resolve();
      await new Promise<void>((resolve) => ctx.signal.addEventListener("abort", () => resolve(), { once: true }));
      return { aborted: true };
    });

    await exec1.submit(scopeA, {
      taskType: "idem.job",
      payload: { job: 1 },
      idempotencyKey: "shared-idem-key",
    });
    await started.promise;
    await exec1.shutdown({ abortRunning: true });

    // Re-submitting same idempotencyKey + payload on a second executor reusing adapter.idempotency succeeds because shutdown marked it retryable!
    const exec2 = new InMemoryBackgroundExecutor({
      acceptedAuthority: auth,
      idempotencyStore: adapter.idempotency,
      authorizeExecution: async () => ({ allowed: true, reasonCode: "ok" }),
    });
    exec2.registerHandler("idem.job", async () => ({ recovered: true }));
    const rerun = await exec2.submit(scopeA, {
      taskType: "idem.job",
      payload: { job: 1 },
      idempotencyKey: "shared-idem-key",
    });
    const completed = await exec2.waitForTask(scopeA, rerun.taskId);
    expect(completed?.status).toBe("completed");
    expect(completed?.output).toEqual({ recovered: true });

    // Tenant B remains completely isolated from Tenant A's shared executor & storage
    expect(await exec2.getTask(scopeB, rerun.taskId)).toBeUndefined();
    await exec2.shutdown();
    await adapter.dispose();
  });
});
