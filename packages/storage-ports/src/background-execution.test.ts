import { describe, expect, it } from "vitest";
import type { AuditEvent, AuditSinkPort, AuthorizationDecision, TenantContext } from "@niop/core-contracts";
import {
  InMemoryBackgroundExecutor,
  StorageError,
  type TaskExecutionAuthRequest,
} from "./index.js";
import { createTenantScopeAuthority } from "./authority-internals.js";

const testTenantAuthority = createTenantScopeAuthority({
  authorityName: "isolated-test-bg-authority",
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

describe("M1-09 Process-Local Background Execution Foundation", () => {
  it("runs closed-registry handlers with tenant/correlation/workflow lineage and truthful capabilities", async () => {
    let nowMs = 1_700_000_000_000;
    const auditEvents: AuditEvent[] = [];
    const auditSink: AuditSinkPort = {
      async record(event) {
        auditEvents.push(event);
      },
    };

    const executor = new InMemoryBackgroundExecutor({
      acceptedAuthority: testTenantAuthority,
      nowMsProvider: () => nowMs,
      auditSink,
      authorizeExecution: async (): Promise<AuthorizationDecision> => ({
        allowed: true,
        reasonCode: "allowed",
      }),
    });

    expect(executor.capabilities.durability).toBe("ephemeral");
    expect(executor.capabilities.processLocal).toBe(true);
    expect(executor.capabilities.sharedAcrossInstances).toBe(false);
    expect(executor.capabilities.durableTaskScheduling).toBe(false);
    expect(executor.capabilities.cancellationSupported).toBe(true);
    expect(executor.capabilities.gracefulShutdownSupported).toBe(true);
    expect(executor.capabilities.guaranteedDelivery).toBe("best_effort_process_local");

    executor.registerHandler("index.refresh", async (ctx) => {
      nowMs += 250;
      return {
        refreshed: true,
        tenant: ctx.tenantContext.tenantId,
        wf: ctx.workflowExecutionId,
        step: ctx.workflowStepId,
        payload: ctx.payload,
      };
    });

    const scope = makeScope("tenant-bg-1", "actor-1", "corr-1");
    const submitted = await executor.submit(scope, {
      taskType: "index.refresh",
      payload: { corpus: "incidents", maxDocs: 25 },
      causationId: "cause-1",
      resourceId: "res-9",
      workflowExecutionId: "wf-exec-100",
      workflowStepId: "step-index",
      metadata: { origin: "unit-test" },
    });

    expect(submitted.status).toBe("pending");
    expect(submitted.tenantId).toBe("tenant-bg-1");
    expect(submitted.correlationId).toBe("corr-1");
    expect(submitted.causationId).toBe("cause-1");
    expect(submitted.workflowExecutionId).toBe("wf-exec-100");
    expect(submitted.workflowStepId).toBe("step-index");

    const completed = await executor.waitForTask(scope, submitted.taskId);
    expect(completed?.status).toBe("completed");
    expect(completed?.output).toEqual({
      refreshed: true,
      tenant: "tenant-bg-1",
      wf: "wf-exec-100",
      step: "step-index",
      payload: { corpus: "incidents", maxDocs: 25 },
    });

    const listed = await executor.listTasks(scope, { status: "completed" });
    expect(listed.map((r) => r.taskId)).toEqual([submitted.taskId]);

    expect(auditEvents.map((e) => e.action)).toEqual([
      "background_task.submitted",
      "background_task.completed",
    ]);

    await executor.shutdown();
  });

  it("rejects unregistered handlers, arbitrary function payloads, and secret-bearing payloads", async () => {
    const executor = new InMemoryBackgroundExecutor({
      acceptedAuthority: testTenantAuthority,
      authorizeExecution: async () => ({ allowed: true, reasonCode: "allowed" }),
    });
    executor.registerHandler("safe.job", async () => ({ ok: true }));
    const scope = makeScope("tenant-sec");

    // Unregistered handler rejected fail-closed
    await expect(
      executor.submit(scope, {
        taskType: "unregistered.eval",
        payload: { x: 1 },
      })
    ).rejects.toMatchObject({ code: "task_handler_not_registered" });

    // Function inside payload rejected (no dynamic code transfer)
    await expect(
      executor.submit(scope, {
        taskType: "safe.job",
        payload: { fn: () => "evil" },
      })
    ).rejects.toMatchObject({ code: "validation_failed" });

    // Secret keys and bearer tokens inside payload rejected fail-closed
    await expect(
      executor.submit(scope, {
        taskType: "safe.job",
        payload: { apiKey: "sk-live-secret-123" },
      })
    ).rejects.toMatchObject({ code: "secret_payload_forbidden" });

    await expect(
      executor.submit(scope, {
        taskType: "safe.job",
        payload: { note: "Authorization Bearer eyJhbGciOi..." },
      })
    ).rejects.toMatchObject({ code: "secret_payload_forbidden" });

    // Plain forged object rejected as TrustedTenantScope
    await expect(
      executor.submit({ tenantId: "tenant-sec" } as never, {
        taskType: "safe.job",
        payload: { ok: true },
      })
    ).rejects.toMatchObject({ code: "invalid_tenant_context" });

    await executor.shutdown();
  });

  it("revalidates authorization at execution time and denies revoked principals before running handler", async () => {
    let permitActor = true;
    let handlerCalls = 0;
    const authRequests: TaskExecutionAuthRequest[] = [];
    const authGate = deferred<void>();

    const executor = new InMemoryBackgroundExecutor({
      acceptedAuthority: testTenantAuthority,
      authorizeExecution: async (req) => {
        authRequests.push(req);
        await authGate.promise;
        return permitActor
          ? { allowed: true, reasonCode: "allowed" }
          : { allowed: false, reasonCode: "actor_permission_revoked" };
      },
    });

    executor.registerHandler(
      "sensitive.sync",
      async () => {
        handlerCalls += 1;
        return { synced: true };
      },
      { defaultMaxAttempts: 3, requiredPermission: "sync.execute" }
    );

    const scopeA = makeScope("tenant-auth", "actor-revoked");
    const scopeB = makeScope("tenant-other", "actor-other");

    const task = await executor.submit(scopeA, {
      taskType: "sensitive.sync",
      payload: { target: "catalog" },
    });

    // Simulate permission revocation occurring after submit() but before worker dispatch completes auth check
    permitActor = false;
    authGate.resolve();

    const finished = await executor.waitForTask(scopeA, task.taskId);
    expect(finished?.status).toBe("failed");
    expect(finished?.failureCode).toBe("actor_permission_revoked");
    expect(finished?.attemptCount).toBe(1); // Non-retryable auth denial must NOT retry
    expect(handlerCalls).toBe(0);
    expect(authRequests).toHaveLength(1);

    // Cross-tenant task inspection or cancellation fails closed
    expect(await executor.getTask(scopeB, task.taskId)).toBeUndefined();
    expect(await executor.listTasks(scopeB)).toHaveLength(0);
    await expect(executor.cancel(scopeB, task.taskId, "attacker_cancel")).rejects.toMatchObject({
      code: "task_not_found",
    });

    await executor.shutdown();
  });

  it("supports deterministic cancellation, bounded retries, idempotent submissions, and graceful shutdown", async () => {
    let transientCalls = 0;
    let nextRunAllowed = deferred<void>();
    let activeRunCount = 0;
    const firstStarted = deferred<void>();
    const secondStarted = deferred<void>();

    const executor = new InMemoryBackgroundExecutor({
      acceptedAuthority: testTenantAuthority,
      maxConcurrent: 1,
      authorizeExecution: async () => ({ allowed: true, reasonCode: "allowed" }),
    });

    executor.registerHandler(
      "flaky.job",
      async () => {
        transientCalls += 1;
        if (transientCalls < 3) {
          throw new StorageError("validation_failed", "transient_backend_glitch Bearer secret-should-redact");
        }
        return { ok: true, attempts: transientCalls };
      },
      { defaultMaxAttempts: 3, retryableErrorCodes: ["validation_failed"] }
    );

    executor.registerHandler("long.job", async (ctx) => {
      activeRunCount += 1;
      if (activeRunCount === 1) {
        firstStarted.resolve();
      } else {
        secondStarted.resolve();
      }
      await new Promise<void>((resolve) => {
        ctx.signal.addEventListener("abort", () => resolve(), { once: true });
        void nextRunAllowed.promise.then(resolve);
      });
      return { finished: true };
    });

    const scope = makeScope("tenant-ops");

    // Bounded retries succeed on 3rd attempt
    const retriedTask = await executor.submit(scope, {
      taskType: "flaky.job",
      payload: { item: "x" },
      idempotencyKey: "idem-flaky-1",
    });

    // Idempotent duplicate submission returns existing task without spawning duplicate execution
    const duplicateTask = await executor.submit(scope, {
      taskType: "flaky.job",
      payload: { item: "x" },
      idempotencyKey: "idem-flaky-1",
    });
    expect(duplicateTask.taskId).toBe(retriedTask.taskId);

    // Same idempotencyKey with different payload conflicts
    await expect(
      executor.submit(scope, {
        taskType: "flaky.job",
        payload: { item: "DIFFERENT" },
        idempotencyKey: "idem-flaky-1",
      })
    ).rejects.toMatchObject({ code: "idempotency_conflict" });

    const doneRetry = await executor.waitForTask(scope, retriedTask.taskId);
    expect(doneRetry?.status).toBe("completed");
    expect(doneRetry?.attemptCount).toBe(3);

    // Concurrency limit = 1: cancel active task via AbortSignal, let second run, then shutdown with a queued pending 3rd task
    const longTask = await executor.submit(scope, {
      taskType: "long.job",
      payload: { seq: 1 },
    });
    const secondTask = await executor.submit(scope, {
      taskType: "long.job",
      payload: { seq: 2 },
    });

    await firstStarted.promise;
    const cancelledLong = await executor.cancel(scope, longTask.taskId, "operator_cancelled");
    expect(cancelledLong.status).toBe("cancelled");

    await secondStarted.promise;
    const queuedTask = await executor.submit(scope, {
      taskType: "long.job",
      payload: { seq: 3 },
    });

    const shutdownPromise = executor.shutdown();
    nextRunAllowed.resolve();
    await shutdownPromise;

    const afterShutdownSecond = await executor.getTask(scope, secondTask.taskId);
    expect(afterShutdownSecond?.status).toBe("completed");
    const afterShutdownQueued = await executor.getTask(scope, queuedTask.taskId);
    expect(afterShutdownQueued?.status).toBe("cancelled");
    expect(afterShutdownQueued?.cancellationReason).toBe("worker_shutdown_cancelled");

    // New submissions rejected after shutdown
    await expect(
      executor.submit(scope, { taskType: "flaky.job", payload: { after: true } })
    ).rejects.toMatchObject({ code: "adapter_disposed" });
  });
});
