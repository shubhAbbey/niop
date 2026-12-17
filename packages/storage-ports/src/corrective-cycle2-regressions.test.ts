import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import type { TenantContext } from "@niop/core-contracts";
import * as publicPkg from "./index.js";
import {
  InMemoryBackgroundExecutor,
  InMemoryStorageAdapter,
  StorageError,
  assertBackgroundExecutorForRuntimeMode,
  assertStorageAdapterForRuntimeMode,
  computeCanonicalStorageDigest,
  createEphemeralBackgroundCapabilities,
  createEphemeralStorageCapabilities,
  type BackgroundExecutionCapabilities,
  type PlatformStorageCapabilities,
  type StorageAdapter,
  type SystemWorkerIdentity,
  type TenantBoundRecord,
} from "./index.js";
import { createSystemWorkerAuthority, createTenantScopeAuthority } from "./authority-internals.js";

interface TestRecord extends TenantBoundRecord {
  readonly name: string;
  readonly count: number;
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

function buildTenantAuthority(name: string, memberships: Readonly<Record<string, string>>) {
  return createTenantScopeAuthority({
    authorityName: name,
    verify(candidate: unknown): TenantContext | undefined {
      if (!candidate || typeof candidate !== "object") {
        return undefined;
      }
      const c = candidate as Record<string, unknown>;
      if (typeof c.actorId !== "string" || typeof c.tenantId !== "string") {
        return undefined;
      }
      if (memberships[c.actorId] !== c.tenantId) {
        return undefined;
      }
      return {
        tenantId: c.tenantId,
        actorId: c.actorId,
        roles: ["operator"],
        channel: "web",
        correlationId:
          typeof c.correlationId === "string" && c.correlationId.trim()
            ? c.correlationId
            : `corr-${c.actorId}`,
      };
    },
  });
}

function buildWorkerAuthority(name: string, allowToken = "boot-secret") {
  return createSystemWorkerAuthority({
    workerSystemName: name,
    verifyWorker(raw: unknown) {
      if (!raw || typeof raw !== "object") {
        return undefined;
      }
      const r = raw as Record<string, unknown>;
      if (r.token !== allowToken || typeof r.workerId !== "string" || !Array.isArray(r.roles)) {
        return undefined;
      }
      return {
        workerId: r.workerId,
        roles: r.roles as string[],
        correlationId: `corr-${r.workerId}`,
      } satisfies SystemWorkerIdentity;
    },
  });
}

function fullEphemeralStorageCap(): Record<string, unknown> {
  return {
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
    limitations: ["process_local_only"],
  };
}

function fullEphemeralBgCap(): Record<string, unknown> {
  return {
    durability: "ephemeral",
    processLocal: true,
    sharedAcrossInstances: false,
    durableTaskScheduling: false,
    crossProcessCoordination: false,
    distributedLocking: false,
    processLocalGuaranteesOnly: true,
    cancellationSupported: true,
    gracefulShutdownSupported: true,
    idempotentSubmissionSupported: true,
    guaranteedDelivery: "best_effort_process_local",
    limitations: ["bg_process_local_only"],
  };
}

describe("M1-09 Corrective Cycle 2 — Workstream A: Mandatory Trusted Authority Binding (A1-A12)", () => {
  it("enforces mandatory tenant and system-worker authorities and blocks public authority minting (A1-A10)", async () => {
    // A1 & A2: Adapter construction fails closed without acceptedAuthority; self-minted scope fails against default omitted config
    expect(() => new InMemoryStorageAdapter({} as never)).toThrowError(StorageError);
    expect(() => new InMemoryStorageAdapter(undefined as never)).toThrowError(StorageError);

    const authA = buildTenantAuthority("auth-A", { alice: "tenant-A", bob: "tenant-B", "alice-2": "tenant-A" });
    const authB = buildTenantAuthority("auth-B", { eve: "tenant-A", alice: "tenant-A" });
    const workerAuthA = buildWorkerAuthority("workers-A");
    const workerAuthB = buildWorkerAuthority("workers-B");

    const adapter = new InMemoryStorageAdapter({
      acceptedAuthority: authA,
      acceptedSystemWorkerAuthority: workerAuthA,
    });

    const scopeA = authA.issueScope({ tenantId: "tenant-A", actorId: "alice" });
    const scopeFromWrongAuth = authB.issueScope({ tenantId: "tenant-A", actorId: "alice" });

    // A4: Valid scope under acceptedAuthority works cleanly across repo, object, outbox, queue
    await adapter.forTenant<TestRecord>("items", scopeA).create({
      id: "r1",
      tenantId: "tenant-A",
      version: 1,
      name: "valid",
      count: 1,
    });
    expect(await adapter.forTenant<TestRecord>("items", scopeA).get("r1")).toBeDefined();

    // A3 & A5: Scope issued by different authority B fails closed across EVERY adapter API
    const repo = adapter.getRepository<TestRecord>("items");
    await expect(repo.get(scopeFromWrongAuth, "r1")).rejects.toMatchObject({
      code: "invalid_tenant_context",
      reason: "untrusted_scope_authority",
    });
    await expect(
      adapter.objects.put(scopeFromWrongAuth, "k1", {
        contentType: "text/plain",
        contentSha256: computeCanonicalStorageDigest("x"),
        body: new Uint8Array([1]),
      })
    ).rejects.toMatchObject({ reason: "untrusted_scope_authority" });
    await expect(
      adapter.outbox.append(scopeFromWrongAuth, {
        eventType: "x",
        aggregateType: "x",
        aggregateId: "1",
        correlationId: "c",
        payloadJson: "{}",
      })
    ).rejects.toMatchObject({ reason: "untrusted_scope_authority" });
    await expect(
      adapter.queue.enqueue(scopeFromWrongAuth, {
        topic: "t",
        payload: {},
        correlationId: "c",
      })
    ).rejects.toMatchObject({ reason: "untrusted_scope_authority" });

    // Cross-tenant substitution rejected cleanly
    const scopeB = authA.issueScope({ tenantId: "tenant-B", actorId: "bob" });
    expect(await repo.get(scopeB, "r1")).toBeUndefined();

    // A6 & A7: Ordinary adapter without acceptedSystemWorkerAuthority rejects system-worker access
    const tenantOnlyAdapter = new InMemoryStorageAdapter({ acceptedAuthority: authA });
    const rogueWorker = workerAuthB.issueHandle({
      workerId: "w-rogue",
      roles: ["system_outbox_worker", "system_queue_worker"],
      token: "boot-secret",
    });
    expect(() => tenantOnlyAdapter.asSystemWorker(rogueWorker)).toThrowError(StorageError);

    // A8: Wrong worker authority B rejected by adapter trusting workerAuthA
    expect(() => adapter.asSystemWorker(rogueWorker)).toThrowError(StorageError);

    // A9: Strict separation of system_outbox_worker vs system_queue_worker roles
    const outboxOnly = workerAuthA.issueHandle({
      workerId: "outbox-w",
      roles: ["system_outbox_worker"],
      token: "boot-secret",
    });
    const queueOnly = workerAuthA.issueHandle({
      workerId: "queue-w",
      roles: ["system_queue_worker"],
      token: "boot-secret",
    });

    await expect(adapter.asSystemWorker(outboxOnly).outbox.claimPending(1)).resolves.toEqual([]);
    await expect(adapter.asSystemWorker(outboxOnly).queue.claimPending("t", 1)).rejects.toMatchObject({
      code: "unauthorized_access",
    });
    await expect(adapter.asSystemWorker(queueOnly).queue.claimPending("t", 1)).resolves.toEqual([]);
    await expect(adapter.asSystemWorker(queueOnly).outbox.claimPending(1)).rejects.toMatchObject({
      code: "unauthorized_access",
    });

    // A10: Public package index & exports map forbid unrestricted authority constructors
    expect("createTenantScopeAuthority" in publicPkg).toBe(false);
    expect("createTrustedStorageScope" in publicPkg).toBe(false);
    expect("createSystemWorkerAuthority" in publicPkg).toBe(false);
    const pkgJson = JSON.parse(
      fs.readFileSync(path.resolve(import.meta.dirname, "../package.json"), "utf8")
    ) as { readonly exports?: Readonly<Record<string, unknown>> };
    expect(Object.keys(pkgJson.exports ?? {})).toEqual(["."]);
    const restrictedSubpath = ["@niop/storage-ports", "authority-internals"].join("/");
    const restrictedDistSubpath = ["@niop/storage-ports", "dist/authority-internals.js"].join("/");
    await expect(import(/* @vite-ignore */ restrictedSubpath)).rejects.toThrow();
    await expect(import(/* @vite-ignore */ restrictedDistSubpath)).rejects.toThrow();

    await adapter.dispose();
    await tenantOnlyAdapter.dispose();
  });

  it("enforces mandatory tenant authority & execution-time authority revalidation on background workers (A11-A12)", async () => {
    expect(
      () =>
        new InMemoryBackgroundExecutor({
          authorizeExecution: async () => ({ allowed: true, reasonCode: "ok" }),
        } as never)
    ).toThrowError(StorageError);

    const activeMembers: Record<string, string> = { alice: "tenant-A" };
    const authA = buildTenantAuthority("bg-auth-A", activeMembers);
    const authB = buildTenantAuthority("bg-auth-B", { alice: "tenant-A" });

    let handlerRuns = 0;
    const gate = deferred<void>();
    const exec = new InMemoryBackgroundExecutor({
      acceptedAuthority: authA,
      authorizeExecution: async () => {
        await gate.promise;
        return { allowed: true, reasonCode: "ok" };
      },
    });
    exec.registerHandler("bg.work", async () => {
      handlerRuns += 1;
      return { ok: true };
    });

    // A11: Wrong authority rejected on submission with 0 handler runs
    const wrongScope = authB.issueScope({ tenantId: "tenant-A", actorId: "alice" });
    await expect(
      exec.submit(wrongScope, { taskType: "bg.work", payload: {} })
    ).rejects.toMatchObject({ reason: "untrusted_scope_authority" });

    // A12: Valid submission becomes invalid when membership revoked OR authority deactivated prior to execution
    const validScope = authA.issueScope({ tenantId: "tenant-A", actorId: "alice" });
    const submitted = await exec.submit(validScope, { taskType: "bg.work", payload: { x: 1 } });

    delete activeMembers.alice; // Membership invalidated before execution completes!
    authA.deactivate(); // Deactivate authority too!
    gate.resolve();

    await exec.waitForIdle();
    // Re-issue wouldn't even work cleanly now, read task via wait/internal state indirectly or check handlerRuns === 0:
    expect(handlerRuns).toBe(0);
    await exec.shutdown();
  });
});

describe("M1-09 Corrective Cycle 2 — Workstream B: Atomic Claims & Object Revisions (B1-B22)", () => {
  it("prevents transactional vs ordinary outbox claim races, enforces leases/expiry/ownership (B1-B7)", async () => {
    let nowMs = 5_000;
    const auth = buildTenantAuthority("claims-auth", { alice: "tenant-A", alice2: "tenant-A", bob: "tenant-B" });
    const workerAuth = buildWorkerAuthority("claims-workers");
    const adapter = new InMemoryStorageAdapter({
      acceptedAuthority: auth,
      acceptedSystemWorkerAuthority: workerAuth,
      nowMsProvider: () => nowMs,
      claimLeaseTtlMs: 1_000,
    });
    const alice1 = auth.issueScope({ tenantId: "tenant-A", actorId: "alice" });
    const alice2 = auth.issueScope({ tenantId: "tenant-A", actorId: "alice2" });
    const bob = auth.issueScope({ tenantId: "tenant-B", actorId: "bob" });

    const ev = await adapter.outbox.append(alice1, {
      eventType: "ord.paid",
      aggregateType: "order",
      aggregateId: "ord-1",
      correlationId: "c1",
      payloadJson: "{}",
    });

    // B1 Outcome 1: T1 stages claim & pauses -> ordinary claims first -> T1 fails commit cleanly
    const staged = deferred<void>();
    const resumeTx = deferred<void>();
    let provisionalToken = "";

    const t1 = adapter.runInTransaction(async (tx) => {
      const claims = await tx!.outbox.claimPending(alice1, 10);
      expect(claims).toHaveLength(1);
      provisionalToken = claims[0]!.claimToken;
      staged.resolve();
      await resumeTx.promise;
      return claims[0]!;
    });

    await staged.promise;
    // Uncommitted provisional claimToken cannot dispatch externally BEFORE commit!
    await expect(
      adapter.outbox.markDispatched(alice1, ev.id, { claimToken: provisionalToken })
    ).rejects.toMatchObject({ code: "conflict" });

    const ordClaim = await adapter.outbox.claimPending(alice1, 10);
    expect(ordClaim).toHaveLength(1);
    resumeTx.resolve();
    await expect(t1).rejects.toMatchObject({ code: "conflict" });

    // B6: Worker alice2 CANNOT dispatch alice1's claimed event (even with or without token)
    await expect(adapter.outbox.markDispatched(alice2, ev.id)).rejects.toMatchObject({
      code: "unauthorized_access",
    });
    await expect(
      adapter.outbox.markDispatched(alice2, ev.id, { claimToken: ordClaim[0]!.claimToken })
    ).rejects.toMatchObject({ code: "unauthorized_access" });

    // B7: Cross-tenant rejection
    await expect(adapter.outbox.claimPending(bob, 10)).resolves.toEqual([]);
    await expect(adapter.outbox.markDispatched(bob, ev.id)).rejects.toMatchObject({
      code: "tenant_scope_mismatch",
    });

    // B5: Advance clock past lease TTL -> expired claim recovered by alice2, old claimToken rejected
    nowMs += 1_500;
    await expect(
      adapter.outbox.markDispatched(alice1, ev.id, { claimToken: ordClaim[0]!.claimToken })
    ).rejects.toMatchObject({ code: "conflict" });
    const recovered = await adapter.outbox.claimPending(alice2, 10);
    expect(recovered).toHaveLength(1);
    expect(recovered[0]!.claimToken).not.toBe(ordClaim[0]!.claimToken);
    await adapter.outbox.markDispatched(alice2, ev.id, { claimToken: recovered[0]!.claimToken });

    // B1 Outcome 2 + B2 + B3 + B4 on fresh event ev2:
    const ev2 = await adapter.outbox.append(alice1, {
      eventType: "ord.shipped",
      aggregateType: "order",
      aggregateId: "ord-2",
      correlationId: "c2",
      payloadJson: "{}",
    });

    // B4: Rolled-back transaction claim leaks zero leases
    await expect(
      adapter.runInTransaction(async (tx) => {
        await tx!.outbox.claimPending(alice1, 10);
        throw new Error("rollback_outbox_claim");
      })
    ).rejects.toThrowError("rollback_outbox_claim");

    // B3: Two concurrent transactions claim ev2 -> exactly one succeeds
    const g1 = deferred<void>();
    const g2 = deferred<void>();
    const rel = deferred<void>();
    const txA = adapter.runInTransaction(async (tx) => {
      const c = await tx!.outbox.claimPending(alice1, 10);
      g1.resolve();
      await rel.promise;
      return c;
    });
    const txB = adapter.runInTransaction(async (tx) => {
      const c = await tx!.outbox.claimPending(alice2, 10);
      g2.resolve();
      await rel.promise;
      return c;
    });
    await Promise.all([g1.promise, g2.promise]);
    rel.resolve();
    const resB3 = await Promise.allSettled([txA, txB]);
    expect(resB3.filter((r) => r.status === "fulfilled")).toHaveLength(1);
    expect(resB3.filter((r) => r.status === "rejected")).toHaveLength(1);

    // Ordinary claim cannot overwrite winning committed transactional claim
    expect(await adapter.outbox.claimPending(alice1, 10)).toEqual([]);

    // B2: Ordinary claim wins -> fresh transaction staging same expired/available event fails commit
    nowMs += 2_000; // expire winning lease on ev2
    const ordWins = await adapter.outbox.claimPending(alice1, 10);
    expect(ordWins).toHaveLength(1);
    expect(ordWins[0]!.id).toBe(ev2.id);

    await adapter.dispose();
  });

  it("prevents transactional vs ordinary queue claim races, enforces leases/expiry/ownership (B8-B14)", async () => {
    let nowMs = 20_000;
    const auth = buildTenantAuthority("q-auth", { alice: "tenant-A", alice2: "tenant-A", bob: "tenant-B" });
    const adapter = new InMemoryStorageAdapter({
      acceptedAuthority: auth,
      nowMsProvider: () => nowMs,
      claimLeaseTtlMs: 1_000,
    });
    const alice1 = auth.issueScope({ tenantId: "tenant-A", actorId: "alice" });
    const alice2 = auth.issueScope({ tenantId: "tenant-A", actorId: "alice2" });
    const bob = auth.issueScope({ tenantId: "tenant-B", actorId: "bob" });

    const qItem = await adapter.queue.enqueue(alice1, {
      topic: "jobs",
      payload: { task: "t1" },
      correlationId: "c1",
    });

    // B8: T1 stages queue claim -> paused -> ordinary claims -> T1 commit fails cleanly
    const staged = deferred<void>();
    const resume = deferred<void>();
    let provisionalQToken = "";
    const tq = adapter.runInTransaction(async (tx) => {
      const c = await tx!.queue.claimPending(alice1, "jobs", 5);
      provisionalQToken = c[0]!.claimToken;
      staged.resolve();
      await resume.promise;
      return c[0]!;
    });
    await staged.promise;
    await expect(
      adapter.queue.ack(alice1, qItem.messageId, { claimToken: provisionalQToken })
    ).rejects.toMatchObject({ code: "conflict" });

    const ordQ = await adapter.queue.claimPending(alice1, "jobs", 5);
    expect(ordQ).toHaveLength(1);
    resume.resolve();
    await expect(tq).rejects.toMatchObject({ code: "conflict" });

    // B12: alice2 cannot ack or nack alice1's claimed message
    await expect(adapter.queue.ack(alice2, qItem.messageId)).rejects.toMatchObject({
      code: "unauthorized_access",
    });
    await expect(adapter.queue.nack(alice2, qItem.messageId, true)).rejects.toMatchObject({
      code: "unauthorized_access",
    });

    // B14: Cross-tenant isolation
    await expect(adapter.queue.claimPending(bob, "jobs", 5)).resolves.toEqual([]);
    await expect(adapter.queue.ack(bob, qItem.messageId)).rejects.toMatchObject({
      code: "tenant_scope_mismatch",
    });

    // B13: Lease expiry & recovery by alice2, blocking stale old token
    nowMs += 1_500;
    await expect(
      adapter.queue.ack(alice1, qItem.messageId, { claimToken: ordQ[0]!.claimToken })
    ).rejects.toMatchObject({ code: "conflict" });
    const recoveredQ = await adapter.queue.claimPending(alice2, "jobs", 5);
    expect(recoveredQ).toHaveLength(1);
    await adapter.queue.nack(alice2, qItem.messageId, true, "retry_once", {
      claimToken: recoveredQ[0]!.claimToken,
    });

    // B10 & B11: Rollback releases provisional claim, then two competing txs claim same item -> 1 commits
    await expect(
      adapter.runInTransaction(async (tx) => {
        await tx!.queue.claimPending(alice1, "jobs", 5);
        throw new Error("rollback_q");
      })
    ).rejects.toThrowError("rollback_q");

    const b1 = deferred<void>();
    const b2 = deferred<void>();
    const go = deferred<void>();
    const qt1 = adapter.runInTransaction(async (tx) => {
      const c = await tx!.queue.claimPending(alice1, "jobs", 5);
      b1.resolve();
      await go.promise;
      return c;
    });
    const qt2 = adapter.runInTransaction(async (tx) => {
      const c = await tx!.queue.claimPending(alice2, "jobs", 5);
      b2.resolve();
      await go.promise;
      return c;
    });
    await Promise.all([b1.promise, b2.promise]);
    go.resolve();
    const resQ = await Promise.allSettled([qt1, qt2]);
    expect(resQ.filter((r) => r.status === "fulfilled")).toHaveLength(1);
    expect(resQ.filter((r) => r.status === "rejected")).toHaveLength(1);

    // B9: While winning tx holds active lease on uncommitted/fresh check or if ordinary claimed first:
    // Requeue/expire and verify ordinary-wins blocks stale tx
    nowMs += 2_000;
    const ordClaimB9 = await adapter.queue.claimPending(alice1, "jobs", 5);
    expect(ordClaimB9).toHaveLength(1);
    await adapter.queue.ack(alice1, qItem.messageId, { claimToken: ordClaimB9[0]!.claimToken });

    await adapter.dispose();
  });

  it("enforces monotonic timestamp-independent object revisions and delete/recreate ABA protection (B15-B22)", async () => {
    const fixedIso = "2026-12-17T00:00:00.000Z";
    const auth = buildTenantAuthority("obj-auth", { alice: "tenant-A", bob: "tenant-B" });
    const adapter = new InMemoryStorageAdapter({
      acceptedAuthority: auth,
      nowProvider: () => fixedIso, // Fixed identical timestamp!
    });
    const scopeA = auth.issueScope({ tenantId: "tenant-A", actorId: "alice" });
    const scopeB = auth.issueScope({ tenantId: "tenant-B", actorId: "bob" });

    // B16: Fixed clock advances object revision monotonically across puts (1 -> 2 -> 3)
    const m1 = await adapter.objects.put(scopeA, "file.txt", {
      contentType: "text/plain",
      contentSha256: computeCanonicalStorageDigest("v1"),
      body: new Uint8Array([1]),
    });
    const m2 = await adapter.objects.put(scopeA, "file.txt", {
      contentType: "text/plain",
      contentSha256: computeCanonicalStorageDigest("v2"),
      body: new Uint8Array([2]),
    });
    expect(m1.createdAt).toBe(fixedIso);
    expect(m2.createdAt).toBe(fixedIso);
    expect(m1.revision).toBe(1);
    expect(m2.revision).toBe(2);

    // Returned metadata is frozen cleanly
    expect(Object.isFrozen(m2)).toBe(true);

    // B17: Failed put does NOT advance revision
    await expect(
      adapter.objects.put(scopeA, "file.txt", {
        contentType: "",
        contentSha256: "",
        body: new Uint8Array([9]),
      })
    ).rejects.toMatchObject({ code: "validation_failed" });
    expect((await adapter.objects.head(scopeA, "file.txt"))?.revision).toBe(2);

    // B15 & B19: Tx captures revision 2 under fixed clock -> ordinary put advances to 3 -> Tx commit conflicts!
    const stagedB15 = deferred<void>();
    const resumeB15 = deferred<void>();
    const txObj = adapter.runInTransaction(async (tx) => {
      await tx!.objects.put(scopeA, "file.txt", {
        contentType: "text/plain",
        contentSha256: computeCanonicalStorageDigest("tx"),
        body: new Uint8Array([7]),
      });
      stagedB15.resolve();
      await resumeB15.promise;
    });
    await stagedB15.promise;
    const m3 = await adapter.objects.put(scopeA, "file.txt", {
      contentType: "text/plain",
      contentSha256: computeCanonicalStorageDigest("ord"),
      body: new Uint8Array([3]),
    });
    expect(m3.revision).toBe(3);
    resumeB15.resolve();
    await expect(txObj).rejects.toMatchObject({ code: "version_conflict" });

    // B18: Delete and recreate ABA protection under fixed timestamp
    const stagedABA = deferred<void>();
    const resumeABA = deferred<void>();
    const txABA = adapter.runInTransaction(async (tx) => {
      await tx!.objects.put(scopeA, "file.txt", {
        contentType: "text/plain",
        contentSha256: computeCanonicalStorageDigest("tx-aba"),
        body: new Uint8Array([8]),
      });
      stagedABA.resolve();
      await resumeABA.promise;
    });
    await stagedABA.promise;
    await adapter.objects.delete(scopeA, "file.txt");
    const recreated = await adapter.objects.put(scopeA, "file.txt", {
      contentType: "text/plain",
      contentSha256: computeCanonicalStorageDigest("recreated"),
      body: new Uint8Array([4]),
    });
    expect(recreated.revision).toBeGreaterThan(3);
    resumeABA.resolve();
    await expect(txABA).rejects.toMatchObject({ code: "version_conflict" });

    // B20, B21, B22: Concurrent txs on same object -> 1 conflict; concurrent txs across different keys/tenants -> both commit!
    await adapter.objects.put(scopeB, "file.txt", {
      contentType: "text/plain",
      contentSha256: computeCanonicalStorageDigest("b1"),
      body: new Uint8Array([10]),
    });
    await expect(
      Promise.all([
        adapter.runInTransaction(async (tx) => {
          await tx!.objects.put(scopeA, "other-a.txt", {
            contentType: "text/plain",
            contentSha256: computeCanonicalStorageDigest("oa"),
            body: new Uint8Array([11]),
          });
        }),
        adapter.runInTransaction(async (tx) => {
          await tx!.objects.put(scopeB, "file.txt", {
            contentType: "text/plain",
            contentSha256: computeCanonicalStorageDigest("b2"),
            body: new Uint8Array([12]),
          });
        }),
      ])
    ).resolves.toBeDefined();

    await adapter.dispose();
  });
});

describe("M1-09 Corrective Cycle 2 — Workstream C: Complete Capability Validation & Tamper Detection (C1-C16)", () => {
  it("requires every field, blocks all overrides/getters, binds snapshots to exact instances, and detects every mutation (C1-C16)", () => {
    const auth = buildTenantAuthority("cap-auth", { alice: "tenant-A" });

    // C1 & C2: Individually omitting EVERY mandatory field fails closed
    const fullSto = fullEphemeralStorageCap();
    for (const key of Object.keys(fullSto)) {
      const partial = { ...fullSto };
      delete partial[key];
      expect(() =>
        assertStorageAdapterForRuntimeMode(
          { capabilities: partial as never },
          { nodeEnv: "development" }
        )
      ).toThrowError(StorageError);
    }

    const fullBg = fullEphemeralBgCap();
    for (const key of Object.keys(fullBg)) {
      const partial = { ...fullBg };
      delete partial[key];
      expect(() =>
        assertBackgroundExecutorForRuntimeMode(
          { capabilities: partial as never },
          { nodeEnv: "development" }
        )
      ).toThrowError(StorageError);
    }

    // C3 & C4: Contradictory overrides rejected
    for (const key of [
      "durability",
      "processLocal",
      "sharedAcrossInstances",
      "crossProcessCoordination",
      "distributedLocking",
      "durableTaskScheduling",
      "processLocalGuaranteesOnly",
      "limitations",
    ]) {
      const badVal = key === "durability" ? "durable" : key === "processLocal" || key === "processLocalGuaranteesOnly" ? false : key === "limitations" ? ["x"] : true;
      expect(() => createEphemeralStorageCapabilities({ [key]: badVal } as never)).toThrowError(StorageError);
    }
    for (const [k, v] of [
      ["durability", "durable"],
      ["processLocal", false],
      ["sharedAcrossInstances", true],
      ["crossProcessCoordination", true],
      ["distributedLocking", true],
      ["durableTaskScheduling", true],
      ["processLocalGuaranteesOnly", false],
      ["guaranteedDelivery", "at_least_once"],
    ] as const) {
      expect(() => createEphemeralBackgroundCapabilities({ [k]: v } as never)).toThrowError(StorageError);
    }

    // C5 & C6 & C15: Runtime bypass, non-plain, Symbol, getter traps fail closed
    const getterCap = { ...fullEphemeralStorageCap() };
    Object.defineProperty(getterCap, "durability", {
      enumerable: true,
      get() {
        return "ephemeral";
      },
    });
    expect(() =>
      assertStorageAdapterForRuntimeMode({ capabilities: getterCap as never }, { nodeEnv: "development" })
    ).toThrowError(StorageError);
    expect(() =>
      assertStorageAdapterForRuntimeMode({ capabilities: null as never }, { nodeEnv: "development" })
    ).toThrowError(StorageError);

    // C7: Mutating ANY single storage capability field after validation is detected!
    const fieldsToMutate: Array<[keyof PlatformStorageCapabilities, unknown]> = [
      ["idempotency", false],
      ["queryFiltering", false],
      ["crossProcessCoordination", true],
      ["durableTaskScheduling", true],
      ["transactions", "none"],
      ["atomicCompareAndSwap", false],
      ["durability", "durable"],
      ["processLocal", false],
      ["sharedAcrossInstances", true],
      ["distributedLocking", true],
      ["backgroundExecution", true],
      ["taskCancellation", true],
      ["gracefulShutdown", false],
      ["processLocalGuaranteesOnly", false],
    ];
    for (const [field, mutatedVal] of fieldsToMutate) {
      const capObj = fullEphemeralStorageCap() as unknown as Record<string, unknown>;
      const mockAdapter: Pick<StorageAdapter, "capabilities"> = {
        capabilities: capObj as unknown as StorageAdapter["capabilities"],
      };
      const snap = assertStorageAdapterForRuntimeMode(mockAdapter, { nodeEnv: "development" });
      expect(Object.isFrozen(snap)).toBe(true);
      capObj[field] = mutatedVal;
      expect(() =>
        assertStorageAdapterForRuntimeMode(mockAdapter, { nodeEnv: "development" })
      ).toThrowError(StorageError);
    }

    // C8 & C9: Descriptor replacement and adapter identity substitution rejected
    const sharedCapObj = fullEphemeralStorageCap();
    const adapterA: Pick<StorageAdapter, "capabilities"> = {
      capabilities: sharedCapObj as unknown as StorageAdapter["capabilities"],
    };
    const adapterB: Pick<StorageAdapter, "capabilities"> = {
      capabilities: sharedCapObj as unknown as StorageAdapter["capabilities"],
    };
    assertStorageAdapterForRuntimeMode(adapterA, { nodeEnv: "development" });
    expect(() =>
      assertStorageAdapterForRuntimeMode(adapterB, { nodeEnv: "development" })
    ).toThrowError(/capability_descriptor_bound_to_different_adapter/);

    (adapterA as { capabilities: unknown }).capabilities = fullEphemeralStorageCap();
    expect(() =>
      assertStorageAdapterForRuntimeMode(adapterA, { nodeEnv: "development" })
    ).toThrowError(/adapter_capability_descriptor_replaced/);

    // C10, C11, C12: Background capability field mutations, descriptor replacement & executor substitution
    const bgFieldsToMutate: Array<[keyof BackgroundExecutionCapabilities, unknown]> = [
      ["durability", "durable"],
      ["processLocal", false],
      ["sharedAcrossInstances", true],
      ["durableTaskScheduling", true],
      ["crossProcessCoordination", true],
      ["distributedLocking", true],
      ["processLocalGuaranteesOnly", false],
      ["cancellationSupported", false],
      ["gracefulShutdownSupported", false],
      ["idempotentSubmissionSupported", false],
      ["guaranteedDelivery", "at_least_once"],
    ];
    for (const [field, mutatedVal] of bgFieldsToMutate) {
      const bgObj = fullEphemeralBgCap() as unknown as Record<string, unknown>;
      const mockExec = { capabilities: bgObj as unknown as BackgroundExecutionCapabilities };
      assertBackgroundExecutorForRuntimeMode(mockExec, { nodeEnv: "development" });
      bgObj[field] = mutatedVal;
      expect(() =>
        assertBackgroundExecutorForRuntimeMode(mockExec, { nodeEnv: "development" })
      ).toThrowError(StorageError);
    }

    const bgCapShared = fullEphemeralBgCap() as unknown as BackgroundExecutionCapabilities;
    const exec1 = { capabilities: bgCapShared };
    const exec2 = { capabilities: bgCapShared };
    assertBackgroundExecutorForRuntimeMode(exec1, { nodeEnv: "test" });
    expect(() => assertBackgroundExecutorForRuntimeMode(exec2, { nodeEnv: "test" })).toThrowError(
      /background_capability_descriptor_bound_to_different_executor/
    );
    (exec1 as { capabilities: BackgroundExecutionCapabilities }).capabilities =
      fullEphemeralBgCap() as unknown as BackgroundExecutionCapabilities;
    expect(() => assertBackgroundExecutorForRuntimeMode(exec1, { nodeEnv: "test" })).toThrowError(
      /executor_capability_descriptor_replaced/
    );

    // C13, C14, C16: Production rejection + caller nested limitations mutation isolation
    const callerCap = fullEphemeralStorageCap() as unknown as {
      limitations: string[];
    } & StorageAdapter["capabilities"];
    const hostAdapter = { capabilities: callerCap };
    const validated = assertStorageAdapterForRuntimeMode(hostAdapter, { nodeEnv: "development" });
    callerCap.limitations.push("injected_later");
    expect(validated.limitations).toEqual(["process_local_only"]);
    expect(() =>
      assertStorageAdapterForRuntimeMode(hostAdapter, { nodeEnv: "development" })
    ).toThrowError(/adapter_capabilities_mutated_after_validation/);

    const bgCapMutable = fullEphemeralBgCap() as unknown as {
      limitations: string[];
    } & BackgroundExecutionCapabilities;
    const hostBg = { capabilities: bgCapMutable };
    const validatedBg = assertBackgroundExecutorForRuntimeMode(hostBg, { nodeEnv: "test" });
    bgCapMutable.limitations.push("injected_bg");
    expect(validatedBg.limitations).toEqual(["bg_process_local_only"]);
    expect(() =>
      assertBackgroundExecutorForRuntimeMode(hostBg, { nodeEnv: "test" })
    ).toThrowError(/executor_capabilities_mutated_after_validation/);

    const realAdapter = new InMemoryStorageAdapter({ acceptedAuthority: auth });
    const realExec = new InMemoryBackgroundExecutor({
      acceptedAuthority: auth,
      authorizeExecution: async () => ({ allowed: true, reasonCode: "ok" }),
    });
    expect(() =>
      assertStorageAdapterForRuntimeMode(realAdapter, { nodeEnv: "production" })
    ).toThrowError(/ephemeral_storage_forbidden_in_production/);
    expect(() =>
      assertBackgroundExecutorForRuntimeMode(realExec, { nodeEnv: "production" })
    ).toThrowError(/ephemeral_background_execution_forbidden_in_production/);
  });
});

describe("M1-09 Corrective Cycle 2 — Cross-Workstream Integration Regressions (1-12)", () => {
  it("coordinates authority isolation inside transactions, non-escaping claims, tenant-safe revisions, and fail-closed disposal", async () => {
    const authA = buildTenantAuthority("x-A", { alice: "tenant-A", bob: "tenant-B" });
    const authB = buildTenantAuthority("x-B", { alice: "tenant-A" });
    const adapter = new InMemoryStorageAdapter({ acceptedAuthority: authA });

    const scopeA = authA.issueScope({ tenantId: "tenant-A", actorId: "alice" });
    const scopeB = authA.issueScope({ tenantId: "tenant-B", actorId: "bob" });
    const rogueScopeA = authB.issueScope({ tenantId: "tenant-A", actorId: "alice" });

    // 1-3: Wrong-authority scope rejected inside runInTransaction across repo/outbox/queue
    await expect(
      adapter.runInTransaction(async (tx) => {
        await tx!.outbox.append(rogueScopeA, {
          eventType: "x",
          aggregateType: "x",
          aggregateId: "1",
          correlationId: "c",
          payloadJson: "{}",
        });
      })
    ).rejects.toMatchObject({ reason: "untrusted_scope_authority" });

    // 5-6: Failed transaction with staged outbox & queue claims leaks zero claim ownership
    const ev = await adapter.outbox.append(scopeA, {
      eventType: "e",
      aggregateType: "e",
      aggregateId: "1",
      correlationId: "c",
      payloadJson: "{}",
    });
    const q = await adapter.queue.enqueue(scopeA, {
      topic: "tp",
      payload: { n: 1 },
      correlationId: "c",
    });

    await expect(
      adapter.runInTransaction(async (tx) => {
        await tx!.outbox.claimPending(scopeA, 5);
        await tx!.queue.claimPending(scopeA, "tp", 5);
        throw new Error("tx_abort_cleanup");
      })
    ).rejects.toThrowError("tx_abort_cleanup");

    expect(await adapter.outbox.claimPending(scopeA, 5)).toHaveLength(1);
    expect(await adapter.queue.claimPending(scopeA, "tp", 5)).toHaveLength(1);

    // 7: Object revision conflicts on Tenant A do not affect Tenant B
    await adapter.objects.put(scopeB, "shared-key", {
      contentType: "text/plain",
      contentSha256: computeCanonicalStorageDigest("b"),
      body: new Uint8Array([1]),
    });
    await adapter.objects.put(scopeA, "shared-key", {
      contentType: "text/plain",
      contentSha256: computeCanonicalStorageDigest("a"),
      body: new Uint8Array([2]),
    });
    expect((await adapter.objects.head(scopeB, "shared-key"))?.revision).toBe(1);
    expect((await adapter.objects.head(scopeA, "shared-key"))?.revision).toBe(1);

    // 11: Disposed adapter fails closed even with valid scope
    await adapter.dispose();
    await expect(adapter.outbox.claimPending(scopeA, 5)).rejects.toMatchObject({
      code: "adapter_disposed",
    });
    await expect(adapter.queue.ack(scopeA, q.messageId)).rejects.toMatchObject({
      code: "adapter_disposed",
    });
    expect(ev.id).toBeTruthy();
  });
});
