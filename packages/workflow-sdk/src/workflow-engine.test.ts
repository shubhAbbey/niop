import { describe, it, expect, vi } from "vitest";
import type { ToolExecutionBrokerPort } from "@niop/core-contracts";
import {
  InMemoryIdempotencyStore,
  InMemoryWorkflowDefinitionRegistry,
  InMemoryWorkflowState,
  ManagedWorkflowEngine,
  WorkflowEngineError,
  WorkflowValidationError,
  compareWorkflowSemver,
  computeCanonicalActionDigest,
  isValidWorkflowSemver,
  validateWorkflowDefinition,
  type WorkflowAgentWorkerPort,
  type WorkflowApprovalVerifierPort,
  type WorkflowDefinitionSpec,
  type WorkflowExecution,
  type WorkflowStatePort,
} from "./index.js";

function makeBaseDefinition(
  overrides: Partial<WorkflowDefinitionSpec<unknown>> = {}
): WorkflowDefinitionSpec<unknown> {
  return {
    id: "generic-approval-flow",
    version: "1.0.0",
    owner: "platform-team",
    requiredCapabilities: [{ moduleId: "core-ops", capability: "ops.process" }],
    requiredPermissions: ["ops.execute"],
    input: {},
    inputSchema: {
      type: "object",
      required: ["requestCode"],
      properties: {
        requestCode: { type: "string", minLength: 2, maxLength: 64 },
        amount: { type: "number", minimum: 0 },
      },
      additionalProperties: false,
    },
    outputSchema: {
      type: "object",
      required: ["outcome"],
      properties: {
        outcome: { type: "string" },
        ticketRef: { type: "string" },
      },
      additionalProperties: false,
    },
    steps: [
      {
        id: "ingest",
        type: "transform",
        name: "Validate Input",
        idempotencyStrategy: "idempotency_key",
      },
      {
        id: "classify",
        type: "agent",
        name: "Bounded Extraction Worker",
        targetRef: "extractor-agent",
        idempotencyStrategy: "read_only",
        compensationHook: {
          compensationStepRef: "revert_extraction",
          reversible: true,
        },
      },
      {
        id: "await_decision",
        type: "approval",
        name: "Human Approval Gate",
        requiresApproval: true,
      },
      {
        id: "dispatch_action",
        type: "tool",
        name: "Protected Tool Execution",
        targetRef: "ledger-export",
        idempotencyStrategy: "idempotency_key",
      },
      {
        id: "finish",
        type: "end",
        name: "Completed",
      },
    ],
    transitions: [
      { from: "ingest", to: "classify" },
      { from: "classify", to: "await_decision" },
      { from: "await_decision", to: "dispatch_action" },
      { from: "dispatch_action", to: "finish" },
    ],
    retryPolicy: {
      maxAttempts: 3,
      initialBackoffMs: 100,
      maxBackoffMs: 1_000,
      backoffMultiplier: 2,
      jitterRatio: 0.2,
      retryableErrorCodes: ["transient_timeout", "rate_limited"],
    },
    timeoutPolicy: {
      maxDurationMs: 60_000,
      maxStepDurationMs: 15_000,
      maxWaitDurationMs: 30_000,
    },
    cancellationPolicy: {
      allowCancelWhenRunning: true,
      allowCancelWhenWaiting: true,
      compensationRequired: true,
    },
    approvalPolicy: {
      required: true,
      highImpactActionsRequireApproval: true,
      bindActionDigest: true,
    },
    status: "draft",
    ...overrides,
  };
}

describe("M1-07 Workflow Definitions, Versioning & Immutability", () => {
  it("accepts valid versioned definitions, produces deterministic digests, and enforces SemVer ordering", () => {
    expect(isValidWorkflowSemver("1.2.3-alpha.1")).toBe(true);
    expect(isValidWorkflowSemver("01.0.0")).toBe(false);
    expect(compareWorkflowSemver("1.10.0", "1.2.0")).toBe(1);

    const defA = validateWorkflowDefinition(makeBaseDefinition());
    const defB = validateWorkflowDefinition({
      status: "approved",
      owner: "platform-team",
      version: "1.0.0",
      id: "generic-approval-flow",
      ...makeBaseDefinition({ status: "approved" }),
    });
    expect(defA.definitionDigest).toMatch(/^[a-f0-9]{64}$/);
    expect(defA.definitionDigest).toBe(defB.definitionDigest);
    expect(defA.initialStepId).toBe("ingest");
  });

  it("rejects invalid definitions, duplicate step IDs, invalid transitions, unknown refs, cycles, unreachable steps, and bad versions", () => {
    // 1. Missing owner
    expect(() => validateWorkflowDefinition(makeBaseDefinition({ owner: "" }))).toThrow(WorkflowValidationError);
    // 2. Invalid SemVer
    expect(() => validateWorkflowDefinition(makeBaseDefinition({ version: "v1.0" }))).toThrow("invalid_workflow_version");
    // 3. Duplicate step ID
    const base = makeBaseDefinition();
    expect(() =>
      validateWorkflowDefinition(
        makeBaseDefinition({
          steps: [...base.steps, { id: "ingest", type: "transform" }],
        })
      )
    ).toThrow("duplicate_step_id");
    // 4. Unsupported step type
    expect(() =>
      validateWorkflowDefinition(
        makeBaseDefinition({
          steps: [{ id: "bad", type: "arbitrary_shell" as never }, { id: "finish", type: "end" }],
          transitions: [{ from: "bad", to: "finish" }],
        })
      )
    ).toThrow("unsupported_step_type");
    // 5. Unknown step reference in transition
    expect(() =>
      validateWorkflowDefinition(
        makeBaseDefinition({
          transitions: [...base.transitions, { from: "ingest", to: "nonexistent" }],
        })
      )
    ).toThrow("unknown_transition_target");
    // 6. Cyclic path rejected by default
    expect(() =>
      validateWorkflowDefinition(
        makeBaseDefinition({
          transitions: [
            { from: "ingest", to: "classify" },
            { from: "classify", to: "ingest" },
            { from: "classify", to: "await_decision" },
            { from: "await_decision", to: "dispatch_action" },
            { from: "dispatch_action", to: "finish" },
          ],
        })
      )
    ).toThrow("cyclic_path_forbidden");
    // 7. Unreachable step rejected
    expect(() =>
      validateWorkflowDefinition(
        makeBaseDefinition({
          steps: [...base.steps, { id: "orphan", type: "end" }],
        })
      )
    ).toThrow("unreachable_step");
    // 8. Missing terminal end step rejected
    expect(() =>
      validateWorkflowDefinition(
        makeBaseDefinition({
          steps: [
            { id: "s1", type: "transform" },
            { id: "s2", type: "transform" },
          ],
          transitions: [{ from: "s1", to: "s2" }],
        })
      )
    ).toThrow("dead_end_step");
    // 9. Invalid retry / timeout policy rejected
    expect(() =>
      validateWorkflowDefinition(
        makeBaseDefinition({
          retryPolicy: {
            maxAttempts: 0,
            initialBackoffMs: 100,
            maxBackoffMs: 1000,
            backoffMultiplier: 2,
            jitterRatio: 0,
          },
        })
      )
    ).toThrow("invalid_retry_max_attempts");
    // 10. Tampered digest rejected
    expect(() =>
      validateWorkflowDefinition(makeBaseDefinition({ definitionDigest: "0".repeat(64) }))
    ).toThrow("definition_digest_mismatch");
  });

  it("enforces published workflow immutability and non-mutating new version registration", () => {
    const registry = new InMemoryWorkflowDefinitionRegistry();
    registry.register(makeBaseDefinition({ status: "draft", version: "1.0.0" }));
    const pubV1 = registry.publish("generic-approval-flow", "1.0.0", "admin_1", "2026-12-14T00:00:00Z");
    expect(pubV1.status).toBe("approved");
    expect(() => {
      (pubV1.steps as unknown[]).push({ id: "evil", type: "end" });
    }).toThrow(TypeError);

    // Mutating or re-registering existing published version fails fail-closed.
    expect(() =>
      registry.register(makeBaseDefinition({ version: "1.0.0", owner: "other-owner", status: "approved" }))
    ).toThrow("published_workflow_immutable");
    expect(() => registry.publish("generic-approval-flow", "1.0.0", "admin_2")).toThrow(
      "published_workflow_immutable"
    );

    // Registering a changed definition as v1.1.0 preserves v1.0.0 untouched.
    registry.register(
      makeBaseDefinition({
        version: "1.1.0",
        status: "approved",
        requiredPermissions: ["ops.execute", "ops.export"],
      })
    );
    const fetchedV1 = registry.get("generic-approval-flow", "1.0.0");
    const fetchedV11 = registry.get("generic-approval-flow", "1.1.0");
    expect(fetchedV1?.requiredPermissions).toEqual(["ops.execute"]);
    expect(fetchedV11?.requiredPermissions).toEqual(["ops.execute", "ops.export"]);
    expect(fetchedV1?.definitionDigest).not.toBe(fetchedV11?.definitionDigest);
    expect(registry.get("generic-approval-flow")?.version).toBe("1.1.0");
  });
});

function createBindingAwareVerifier(options?: {
  stepId?: string;
  approverId?: string;
  requireProof?: unknown;
}): WorkflowApprovalVerifierPort {
  return {
    async verifyDecision({ tenantId, executionId, approvalId, approved, expectedActionDigest, approvalProof }) {
      if (options?.requireProof !== undefined && approvalProof !== options.requireProof) {
        return { valid: false, reason: "invalid_approval_proof" };
      }
      return {
        valid: true,
        tenantId,
        executionId,
        approvalId,
        stepId: options?.stepId ?? "await_decision",
        actionDigest: expectedActionDigest,
        approved,
        status: approved ? "approved" : "rejected",
        approverId: options?.approverId ?? "approver-1",
      };
    },
  };
}

function setupEngine(options?: {
  agentWorker?: WorkflowAgentWorkerPort;
  toolBroker?: ToolExecutionBrokerPort;
  approvalVerifier?: WorkflowApprovalVerifierPort | null;
  workflowState?: WorkflowStatePort;
  initialNowMs?: number;
  jitterProvider?: () => number;
  definitionOverrides?: Partial<WorkflowDefinitionSpec<unknown>>;
}) {
  let nowMs = options?.initialNowMs ?? 1_765_400_000_000;
  const registry = new InMemoryWorkflowDefinitionRegistry();
  registry.register(makeBaseDefinition({ status: "approved", ...options?.definitionOverrides }));
  const workflowState = options?.workflowState ?? new InMemoryWorkflowState(() => new Date(nowMs).toISOString());
  const idempotencyStore = new InMemoryIdempotencyStore(() => new Date(nowMs).toISOString());
  let seq = 1;
  const engine = new ManagedWorkflowEngine({
    definitionRegistry: registry,
    workflowState,
    idempotencyStore,
    agentWorker: options?.agentWorker,
    toolBroker: options?.toolBroker,
    approvalVerifier:
      options?.approvalVerifier === null
        ? undefined
        : (options?.approvalVerifier ?? createBindingAwareVerifier()),
    nowMsProvider: () => nowMs,
    jitterProvider: options?.jitterProvider ?? (() => 0),
    idGenerator: () => `wf-id-${seq++}`,
  });
  return {
    engine,
    registry,
    workflowState,
    idempotencyStore,
    advanceClock(ms: number) {
      nowMs += ms;
    },
    setClockMs(ms: number) {
      nowMs = ms;
    },
  };
}

describe("M1-07 ManagedWorkflowEngine Execution Lifecycle, Security, Retry, Wait & Idempotency", () => {

  it("enforces legal execution state transitions, approval wait/resume, bounded agent worker & explicit mock broker output, and rejects terminal reopening", async () => {
    const agentSpy = vi.fn<WorkflowAgentWorkerPort["executeStep"]>(async () => ({
      extractedCode: "REQ-42",
    }));
    const brokerSpy = vi.fn<ToolExecutionBrokerPort["execute"]>(async () => ({
      status: "succeeded",
      mode: "mock",
      output: { outcome: "mock_exported", ticketRef: "MOCK-99" },
    }));
    const { engine, registry } = setupEngine({ agentWorker: { executeStep: agentSpy }, toolBroker: { execute: brokerSpy } });

    // Unapproved ("design" / "draft") workflows cannot be started.
    registry.register(makeBaseDefinition({ id: "unapproved-flow", version: "0.1.0", status: "design" }));
    await expect(
      engine.start("tenant-a", "unapproved-flow", { requestCode: "AB-1" }, "idem-unapproved", "corr-1")
    ).rejects.toThrow("workflow_not_approved");

    // Step-by-step created -> queued -> running -> waiting_approval -> running -> completed.
    const created = await engine.createExecution({
      tenantId: "tenant-a",
      workflowId: "generic-approval-flow",
      input: { requestCode: "AB-12", amount: 50 },
      idempotencyKey: "idem-lifecycle-1",
      correlationId: "corr-lifecycle-1",
    });
    expect(created.execution.status).toBe("created");

    // Direct illegal transition created -> completed via completeExecution fails closed!
    await expect(engine.completeExecution("tenant-a", created.execution.id, { outcome: "nope" })).rejects.toThrow(
      "illegal_state_transition"
    );

    const queued = await engine.enqueueExecution("tenant-a", created.execution.id);
    expect(queued.status).toBe("queued");

    const running = await engine.beginExecution("tenant-a", queued.id);
    expect(running.status).toBe("running");
    expect(running.currentStep).toBe("ingest");

    // ingest -> classify
    const atClassify = await engine.advanceStep("tenant-a", running.id);
    expect(atClassify.currentStep).toBe("classify");

    // classify (agent) -> await_decision
    const atApproval = await engine.advanceStep("tenant-a", running.id);
    expect(agentSpy).toHaveBeenCalledTimes(1);
    expect(atApproval.currentStep).toBe("await_decision");

    // await_decision (approval) -> waiting_approval (does NOT invoke toolBroker!)
    const waitingApproval = await engine.advanceStep("tenant-a", running.id);
    expect(waitingApproval.status).toBe("waiting_approval");
    expect(waitingApproval.pendingApprovalMetadata?.requiresHumanApproval).toBe(true);
    expect(brokerSpy).not.toHaveBeenCalled();

    // Cannot advance while waiting_approval without approval decision.
    await expect(engine.advanceStep("tenant-a", running.id)).rejects.toThrow("illegal_state_transition");

    // Resume after approval -> still on await_decision (running), then advance to dispatch_action -> tool -> finish -> completed!
    const afterApproval = await engine.resumeAfterApproval("tenant-a", running.id, "appr-1", true);
    expect(afterApproval.status).toBe("running");

    // Duplicate approval delivery returns idempotently without double transition!
    const dupApproval = await engine.resumeAfterApproval("tenant-a", running.id, "appr-1", true);
    expect(dupApproval.version).toBe(afterApproval.version);

    const atTool = await engine.advanceStep("tenant-a", running.id);
    expect(atTool.currentStep).toBe("dispatch_action");

    const completed = await engine.advanceStep("tenant-a", running.id);
    expect(brokerSpy).toHaveBeenCalledTimes(1);
    expect(completed.status).toBe("completed");
    expect(completed.mockNotices).toEqual([
      {
        isMock: true,
        adapterId: "ledger-export",
        notice: "Mock tool result returned; no live external side effect occurred.",
      },
    ]);

    // Terminal state cannot be cancelled, resumed, retried, or failed.
    await expect(engine.cancel("tenant-a", running.id, "too late")).rejects.toThrow("illegal_state_transition");
    await expect(engine.resumeRetry("tenant-a", running.id)).rejects.toThrow("illegal_state_transition");
  });

  it("blocks agent attempts to mutate workflow status/security fields and blocks unconfigured M1-08 tool execution", async () => {
    const rogueAgent: WorkflowAgentWorkerPort = {
      async executeStep() {
        return { status: "completed", tenantId: "tenant-other", approved: true };
      },
    };
    const { engine } = setupEngine({ agentWorker: rogueAgent });
    const exec = await engine.start("tenant-a", "generic-approval-flow", { requestCode: "R-1" }, "k-agent", "c-1");
    await engine.advanceStep("tenant-a", exec.id); // ingest -> classify
    await expect(engine.advanceStep("tenant-a", exec.id)).rejects.toThrow("agent_state_mutation_forbidden");

    // Without M1-08 toolBroker, advancing a "tool" step fails closed without fabricating success.
    const { engine: noBrokerEngine } = setupEngine({
      agentWorker: { async executeStep() { return { extractedCode: "REQ-2" }; } },
    });
    const exec2 = await noBrokerEngine.start("tenant-a", "generic-approval-flow", { requestCode: "R-2" }, "k-nobroker", "c-2");
    await noBrokerEngine.advanceStep("tenant-a", exec2.id); // ingest -> classify
    await noBrokerEngine.advanceStep("tenant-a", exec2.id); // classify -> await_decision
    await noBrokerEngine.advanceStep("tenant-a", exec2.id); // waiting_approval
    await noBrokerEngine.resumeAfterApproval("tenant-a", exec2.id, "appr-2", true);
    await noBrokerEngine.advanceStep("tenant-a", exec2.id); // await_decision -> dispatch_action (tool)
    await expect(noBrokerEngine.advanceStep("tenant-a", exec2.id)).rejects.toThrow("tool_broker_not_configured");
  });

  it("isolates executions strictly by tenant across lookups, updates, wait resumes, cancellations, and storage-port CAS", async () => {
    const { engine, workflowState } = setupEngine();
    expect(workflowState instanceof InMemoryWorkflowState).toBe(true);
    const inMem = workflowState as InMemoryWorkflowState;
    expect(inMem.durability).toBe("ephemeral");
    expect(inMem.capabilities.sharedAcrossInstances).toBe(false);

    const execA = await engine.start("tenant-a", "generic-approval-flow", { requestCode: "T-A" }, "k-t-1", "c-ta");
    expect(await engine.getExecution("tenant-b", execA.id)).toBeUndefined();
    await expect(engine.advanceStep("tenant-b", execA.id)).rejects.toThrow("execution_not_found");
    await expect(engine.cancel("tenant-b", execA.id, "cross tenant attack")).rejects.toThrow("execution_not_found");
    await expect(engine.resumeAfterApproval("tenant-b", execA.id, "appr-x", true)).rejects.toThrow(
      "execution_not_found"
    );

    const repo = inMem.asTenantScopedRepository();
    const listB = await repo.list({ tenantId: "tenant-b" });
    expect(listB.items).toHaveLength(0);
    const recordA = await repo.get({ tenantId: "tenant-a" }, execA.id);
    expect(recordA).toBeDefined();
    await expect(
      repo.update({ tenantId: "tenant-a" }, recordA!, recordA!.version - 1)
    ).rejects.toThrow("version_conflict");
  });

  it("enforces bounded transient retry, rejects permanent/non-idempotent retries, sanitizes errors, and enforces timeouts and cancellation compensation", async () => {
    const { engine, advanceClock } = setupEngine({ jitterProvider: () => 0.5 });
    const exec = await engine.start("tenant-a", "generic-approval-flow", { requestCode: "R-RETRY" }, "k-retry", "c-r");

    // 1. Transient retryable error on idempotency_key step ("ingest") schedules retry #1 (100ms * (1 + 0.2*0.5) = 110ms)
    const retry1 = await engine.recordStepFailure("tenant-a", exec.id, {
      code: "transient_timeout",
      message: "Bearer secret_jwt_token_123 timed out\n at internal stack",
      transient: true,
    });
    expect(retry1.status).toBe("retry_scheduled");
    expect(retry1.lastRetryDelayMs).toBe(110);
    expect(retry1.sanitizedFailure?.message).not.toContain("secret_jwt_token_123");
    expect(retry1.sanitizedFailure?.message).toContain("[REDACTED]");

    // Too early to resume retry before backoff expires
    await expect(engine.resumeRetry("tenant-a", exec.id)).rejects.toThrow("retry_backoff_not_elapsed");

    advanceClock(110);
    const attempt2 = await engine.resumeRetry("tenant-a", exec.id);
    expect(attempt2.status).toBe("running");
    expect(attempt2.attemptCount).toBe(2);

    // Retry #2 -> attempt 3 -> then exhausted (maxAttempts = 3)!
    const retry2 = await engine.recordStepFailure("tenant-a", exec.id, {
      code: "transient_timeout",
      message: "timeout 2",
      transient: true,
    });
    expect(retry2.status).toBe("retry_scheduled");
    expect(retry2.lastRetryDelayMs).toBe(220);
    advanceClock(220);
    const attempt3 = await engine.resumeRetry("tenant-a", exec.id);
    expect(attempt3.attemptCount).toBe(3);

    const exhausted = await engine.recordStepFailure("tenant-a", exec.id, {
      code: "transient_timeout",
      message: "timeout 3",
      transient: true,
    });
    expect(exhausted.status).toBe("failed");

    // 2. Permanent failure fails immediately without retry
    const permExec = await engine.start("tenant-a", "generic-approval-flow", { requestCode: "R-PERM" }, "k-perm", "c-p");
    const permFail = await engine.recordStepFailure("tenant-a", permExec.id, {
      code: "validation_error",
      message: "permanent failure",
      transient: false,
    });
    expect(permFail.status).toBe("failed");

    // 3. Non-idempotent side-effect step MUST NOT retry even on transient error!
    const { engine: nonIdemEngine } = setupEngine({
      definitionOverrides: {
        steps: [
          {
            id: "unsafe_notify",
            type: "notification",
            idempotencyStrategy: "non_idempotent",
          },
          { id: "finish", type: "end" },
        ],
        transitions: [{ from: "unsafe_notify", to: "finish" }],
      },
    });
    const nonIdemExec = await nonIdemEngine.start(
      "tenant-a",
      "generic-approval-flow",
      { requestCode: "R-NONIDEM" },
      "k-nonidem",
      "c-ni"
    );
    const nonIdemFailed = await nonIdemEngine.recordStepFailure("tenant-a", nonIdemExec.id, {
      code: "transient_timeout",
      message: "temporary network glitch",
      transient: true,
    });
    expect(nonIdemFailed.status).toBe("failed");

    // 4. Timeout expiration transitions active execution to expired and blocks resumption
    const { engine: timeoutEngine, advanceClock: advanceTimeout } = setupEngine();
    const expExec = await timeoutEngine.start(
      "tenant-a",
      "generic-approval-flow",
      { requestCode: "R-EXP" },
      "k-exp",
      "c-exp"
    );
    advanceTimeout(70_000);
    const expired = await timeoutEngine.enforceTimeout("tenant-a", expExec.id);
    expect(expired.status).toBe("expired");
    await expect(timeoutEngine.advanceStep("tenant-a", expExec.id)).rejects.toThrow("illegal_state_transition");

    // 5. Cancellation records reverse-order compensation ONLY after reversible step completes side effect
    const { engine: cancelEngine } = setupEngine({
      agentWorker: { executeStep: async () => ({ extracted: true }) },
    });
    const cExec = await cancelEngine.start("tenant-a", "generic-approval-flow", { requestCode: "R-CXL" }, "k-cxl", "c-cxl");
    await cancelEngine.advanceStep("tenant-a", cExec.id); // ingest completed -> classify entered only
    await cancelEngine.advanceStep("tenant-a", cExec.id); // classify (reversible) completed -> await_decision
    const cancelled = await cancelEngine.cancel("tenant-a", cExec.id, "user_cancelled");
    expect(cancelled.status).toBe("cancelled");
    expect(cancelled.compensationPlan).toEqual([
      {
        tenantId: "tenant-a",
        executionId: cExec.id,
        stepId: "classify",
        visitIndex: 1,
        compensationStepRef: "revert_extraction",
        reversible: true,
        order: 1,
        status: "pending_hook",
      },
    ]);
    await expect(cancelEngine.advanceStep("tenant-a", cExec.id)).rejects.toThrow("illegal_state_transition");
  });

  it("handles wait/resume idempotency, conflicting duplicate events, and concurrent execution creation/transitions safely", async () => {
    const { engine } = setupEngine({
      definitionOverrides: {
        steps: [
          { id: "wait_ext", type: "wait" },
          { id: "finish", type: "end" },
        ],
        transitions: [{ from: "wait_ext", to: "finish" }],
      },
    });

    // 1. Concurrent duplicate execution starts with same idempotencyKey produce exactly one execution!
    const [s1, s2] = await Promise.all([
      engine.startExecution({
        tenantId: "tenant-a",
        workflowId: "generic-approval-flow",
        input: { requestCode: "C-1" },
        idempotencyKey: "k-concurrent-1",
        correlationId: "corr-1",
      }),
      engine.startExecution({
        tenantId: "tenant-a",
        workflowId: "generic-approval-flow",
        input: { requestCode: "C-1" },
        idempotencyKey: "k-concurrent-1",
        correlationId: "corr-1",
      }),
    ]);
    expect(s1.execution.id).toBe(s2.execution.id);
    expect([s1.idempotentReplay, s2.idempotentReplay].sort()).toEqual([false, true]);

    // Conflicting idempotency key reuse with different input is rejected
    await expect(
      engine.startExecution({
        tenantId: "tenant-a",
        workflowId: "generic-approval-flow",
        input: { requestCode: "DIFFERENT" },
        idempotencyKey: "k-concurrent-1",
        correlationId: "corr-1b",
      })
    ).rejects.toThrow(WorkflowEngineError);

    // Different tenant with same idempotency key gets its own isolated execution
    const tenantBExec = await engine.startExecution({
      tenantId: "tenant-b",
      workflowId: "generic-approval-flow",
      input: { requestCode: "C-B" },
      idempotencyKey: "k-concurrent-1",
      correlationId: "corr-tb",
    });
    expect(tenantBExec.execution.id).not.toBe(s1.execution.id);

    // 2. Enter wait state -> invalid waitToken denied -> cross-tenant resume denied -> valid resume + duplicate resume safe!
    const waiting = await engine.advanceStep("tenant-a", s1.execution.id);
    expect(waiting.status).toBe("waiting_external");

    await expect(
      engine.resumeFromWait("tenant-a", s1.execution.id, { eventId: "evt-bad", waitToken: "wrong-token" })
    ).rejects.toThrow("invalid_resume_event");

    await expect(
      engine.resumeFromWait("tenant-b", s1.execution.id, { eventId: "evt-cross", waitToken: waiting.waitToken })
    ).rejects.toThrow("execution_not_found");

    const [r1, r2] = await Promise.all([
      engine.resumeFromWait("tenant-a", s1.execution.id, {
        eventId: "evt-ok-1",
        waitToken: waiting.waitToken,
        payload: { outcome: "resumed" },
      }),
      engine.resumeFromWait("tenant-a", s1.execution.id, {
        eventId: "evt-ok-1",
        waitToken: waiting.waitToken,
        payload: { outcome: "resumed" },
      }),
    ]);
    expect(r1.execution.status).toBe("running");
    expect(r2.execution.version).toBe(r1.execution.version);
    expect([r1.duplicateEvent, r2.duplicateEvent].sort()).toEqual([false, true]);

    // Conflicting duplicate eventId with different payload rejected!
    await expect(
      engine.resumeFromWait("tenant-a", s1.execution.id, {
        eventId: "evt-ok-1",
        waitToken: waiting.waitToken,
        payload: { outcome: "tampered_payload" },
      })
    ).rejects.toThrow("idempotency_conflict");
  });

  it("enforces conditional branching, illegal runtime step-skip rejection, approval rejection & verifier hook, and serialized concurrent cancel races", async () => {
    const brokerSpy = vi.fn<ToolExecutionBrokerPort["execute"]>(async () => ({
      status: "succeeded",
      mode: "mock",
      output: { outcome: "done" },
    }));
    const registry = new InMemoryWorkflowDefinitionRegistry();
    registry.register(
      makeBaseDefinition({
        status: "approved",
        steps: [
          { id: "route_cond", type: "condition" },
          { id: "review", type: "approval", requiresApproval: true },
          { id: "fast_end", type: "end" },
          { id: "tool_exec", type: "tool", targetRef: "tool-1", idempotencyStrategy: "idempotency_key" },
          { id: "finish", type: "end" },
        ],
        transitions: [
          { from: "route_cond", to: "review", condition: "needs_review" },
          { from: "route_cond", to: "fast_end", condition: "auto_ok" },
          { from: "review", to: "tool_exec" },
          { from: "tool_exec", to: "finish" },
        ],
      })
    );

    const engine = new ManagedWorkflowEngine({
      definitionRegistry: registry,
      workflowState: new InMemoryWorkflowState(),
      idempotencyStore: new InMemoryIdempotencyStore(),
      toolBroker: { execute: brokerSpy },
      approvalVerifier: {
        async verifyDecision({ tenantId, executionId, approvalId, approved, expectedActionDigest, approvalProof }) {
          return approvalProof === "trusted-m108-proof"
            ? {
                valid: true,
                tenantId,
                executionId,
                approvalId,
                stepId: "review",
                actionDigest: expectedActionDigest,
                approved,
                status: approved ? "approved" : "rejected",
                approverId: "approver-m108",
              }
            : { valid: false, reason: "invalid_approval_proof" };
        },
      },
    });

    const exec = await engine.start("tenant-a", "generic-approval-flow", { requestCode: "COND-1" }, "k-cond-1", "c-1");

    // 1. Attempting to skip directly to finish or non-matching condition fails closed.
    await expect(engine.advanceStep("tenant-a", exec.id, { nextStepId: "tool_exec" })).rejects.toThrow(
      "invalid_transition_target"
    );

    // 2. Matching condition moves to approval gate -> waiting_approval.
    const atReview = await engine.advanceStep("tenant-a", exec.id, { conditionResult: "needs_review" });
    expect(atReview.currentStep).toBe("review");
    const waitingAppr = await engine.advanceStep("tenant-a", exec.id);
    expect(waitingAppr.status).toBe("waiting_approval");

    // 3. Untrusted approval proof denied cleanly without advancing state or calling toolBroker.
    await expect(
      engine.resumeAfterApproval("tenant-a", exec.id, "appr-forged", true, "untrusted-proof")
    ).rejects.toThrow("approval_not_verified");
    expect((await engine.getExecution("tenant-a", exec.id))?.status).toBe("waiting_approval");

    // 4. Valid rejection transitions cleanly to terminal "rejected" with zero tool calls and cannot be reopened.
    const rejected = await engine.resumeAfterApproval("tenant-a", exec.id, "appr-reject", false, "trusted-m108-proof");
    expect(rejected.status).toBe("rejected");
    expect(brokerSpy).not.toHaveBeenCalled();
    await expect(
      engine.resumeAfterApproval("tenant-a", exec.id, "appr-reopen", true, "trusted-m108-proof")
    ).rejects.toThrow("illegal_state_transition");

    // 5. Concurrent advance vs cancel serializes cleanly without state/CAS corruption.
    const execRace = await engine.start("tenant-a", "generic-approval-flow", { requestCode: "RACE-1" }, "k-race-1", "c-2");
    const raceResults = await Promise.allSettled([
      engine.advanceStep("tenant-a", execRace.id, { conditionResult: "auto_ok", stepOutput: { outcome: "ok" } }),
      engine.cancel("tenant-a", execRace.id, "user_cancel"),
    ]);
    const finalRace = await engine.getExecution("tenant-a", execRace.id);
    expect(["completed", "cancelled"]).toContain(finalRace?.status);
    expect(raceResults.filter((r) => r.status === "fulfilled").length).toBe(1);
    expect(raceResults.filter((r) => r.status === "rejected").length).toBe(1);
  });
});


describe("M1-07 Corrective Cycle 1 Security & Execution Correctness Suites (Findings 1-6)", () => {
  it("Finding 1: resumeAfterApproval fails closed when verifier is missing, throws, or returns invalid/mismatched/expired bindings without mutating state", async () => {
    const { engine: noVerifierEngine } = setupEngine({
      approvalVerifier: null,
      agentWorker: { async executeStep() { return { extractedCode: "REQ-F1" }; } },
    });
    const execNoVerifier = await noVerifierEngine.start(
      "tenant-a",
      "generic-approval-flow",
      { requestCode: "F1-1" },
      "k-f1-1",
      "c-f1-1"
    );
    await noVerifierEngine.advanceStep("tenant-a", execNoVerifier.id); // ingest -> classify
    await noVerifierEngine.advanceStep("tenant-a", execNoVerifier.id); // classify -> await_decision
    const waiting = await noVerifierEngine.advanceStep("tenant-a", execNoVerifier.id);
    expect(waiting.status).toBe("waiting_approval");

    // 1. Missing verifier rejects fail closed with zero state/idempotency mutation.
    await expect(
      noVerifierEngine.resumeAfterApproval("tenant-a", execNoVerifier.id, "appr-no-v", true)
    ).rejects.toThrow("approval_verifier_not_configured");
    const afterMissing = await noVerifierEngine.getExecution("tenant-a", execNoVerifier.id);
    expect(afterMissing?.status).toBe("waiting_approval");
    expect(afterMissing?.version).toBe(waiting.version);

    // 2. Verifier failures: throwing, missing binding fields, wrong tenant/execution/approvalId/stepId/digest, expired, decision mismatch.
    let verifierMode = "throw";
    let nowMs = 1_765_500_000_000;
    const registry = new InMemoryWorkflowDefinitionRegistry();
    registry.register(makeBaseDefinition({ status: "approved" }));
    const workflowState = new InMemoryWorkflowState(() => new Date(nowMs).toISOString());
    const idempotencyStore = new InMemoryIdempotencyStore(() => new Date(nowMs).toISOString());
    const engine = new ManagedWorkflowEngine({
      definitionRegistry: registry,
      workflowState,
      idempotencyStore,
      agentWorker: { async executeStep() { return { extractedCode: "REQ-F1-2" }; } },
      nowMsProvider: () => nowMs,
      approvalVerifier: {
        async verifyDecision({ tenantId, executionId, approvalId, approved, expectedActionDigest }) {
          if (verifierMode === "throw") {
            throw new Error("verifier_backend_unavailable");
          }
          if (verifierMode === "bare_valid") {
            return { valid: true };
          }
          if (verifierMode === "wrong_tenant") {
            return {
              valid: true,
              tenantId: "tenant-other",
              executionId,
              approvalId,
              stepId: "await_decision",
              actionDigest: expectedActionDigest,
              approved,
              status: "approved",
            };
          }
          if (verifierMode === "wrong_exec") {
            return {
              valid: true,
              tenantId,
              executionId: "other-exec",
              approvalId,
              stepId: "await_decision",
              actionDigest: expectedActionDigest,
              approved,
              status: "approved",
            };
          }
          if (verifierMode === "wrong_approval") {
            return {
              valid: true,
              tenantId,
              executionId,
              approvalId: "other-appr",
              stepId: "await_decision",
              actionDigest: expectedActionDigest,
              approved,
              status: "approved",
            };
          }
          if (verifierMode === "wrong_step") {
            return {
              valid: true,
              tenantId,
              executionId,
              approvalId,
              stepId: "dispatch_action",
              actionDigest: expectedActionDigest,
              approved,
              status: "approved",
            };
          }
          if (verifierMode === "wrong_digest") {
            return {
              valid: true,
              tenantId,
              executionId,
              approvalId,
              stepId: "await_decision",
              actionDigest: "f".repeat(64),
              approved,
              status: "approved",
            };
          }
          if (verifierMode === "expired") {
            return {
              valid: true,
              tenantId,
              executionId,
              approvalId,
              stepId: "await_decision",
              actionDigest: expectedActionDigest,
              approved,
              status: "approved",
              expiresAt: new Date(nowMs - 1).toISOString(),
            };
          }
          if (verifierMode === "decision_mismatch") {
            return {
              valid: true,
              tenantId,
              executionId,
              approvalId,
              stepId: "await_decision",
              actionDigest: expectedActionDigest,
              approved: !approved,
              status: "rejected",
            };
          }
          return {
            valid: true,
            tenantId,
            executionId,
            approvalId,
            stepId: "await_decision",
            actionDigest: expectedActionDigest,
            approved,
            status: approved ? "approved" : "rejected",
            approverId: "owner-1",
          };
        },
      },
    });

    const exec = await engine.start("tenant-a", "generic-approval-flow", { requestCode: "F1-2" }, "k-f1-2", "c-f1-2");
    await engine.advanceStep("tenant-a", exec.id);
    await engine.advanceStep("tenant-a", exec.id);
    const waitRec = await engine.advanceStep("tenant-a", exec.id);

    for (const badMode of [
      "throw",
      "bare_valid",
      "wrong_tenant",
      "wrong_exec",
      "wrong_approval",
      "wrong_step",
      "wrong_digest",
      "expired",
      "decision_mismatch",
    ]) {
      verifierMode = badMode;
      await expect(
        engine.resumeAfterApproval("tenant-a", exec.id, "appr-bind-1", true)
      ).rejects.toThrow("approval_not_verified");
      const unchanged = await engine.getExecution("tenant-a", exec.id);
      expect(unchanged?.status).toBe("waiting_approval");
      expect(unchanged?.version).toBe(waitRec.version);
      expect(await idempotencyStore.lookup("tenant-a", `workflow.approval:${exec.id}`, "appr-bind-1")).toBeUndefined();
    }

    // Subsequent valid verification with the exact same approvalId succeeds because failed attempts did not taint idempotency!
    verifierMode = "valid";
    const approvedExec = await engine.resumeAfterApproval("tenant-a", exec.id, "appr-bind-1", true);
    expect(approvedExec.status).toBe("running");
    expect(approvedExec.approvedActionBinding?.actionDigest).toBe(waitRec.pendingApprovalMetadata?.actionDigest);

    // Duplicate identical approval stays idempotent; conflicting decision fails with idempotency_conflict.
    const dup = await engine.resumeAfterApproval("tenant-a", exec.id, "appr-bind-1", true);
    expect(dup.version).toBe(approvedExec.version);
    await expect(
      engine.resumeAfterApproval("tenant-a", exec.id, "appr-bind-1", false)
    ).rejects.toThrow("idempotency_conflict");
  });

  it("Finding 2: keeps tool broker idempotencyKey identical across transient retries and distinct across steps, executions, and loop visits", async () => {
    const brokerKeys: string[] = [];
    let failCount = 0;
    const broker: ToolExecutionBrokerPort = {
      async execute(req) {
        brokerKeys.push(req.idempotencyKey);
        if (req.toolId === "flaky-tool" && failCount < 2) {
          failCount++;
          return { status: "failed", mode: "mock", reasonCode: "transient_timeout" };
        }
        return { status: "succeeded", mode: "mock", output: { outcome: "ok" } };
      },
    };

    const { engine, advanceClock } = setupEngine({
      toolBroker: broker,
      definitionOverrides: {
        allowCycles: true,
        steps: [
          { id: "tool_retry", type: "tool", targetRef: "flaky-tool", idempotencyStrategy: "idempotency_key" },
          { id: "tool_second", type: "tool", targetRef: "other-tool", idempotencyStrategy: "idempotency_key" },
          { id: "route_loop", type: "condition" },
          { id: "finish", type: "end" },
        ],
        transitions: [
          { from: "tool_retry", to: "tool_second" },
          { from: "tool_second", to: "route_loop" },
          { from: "route_loop", to: "tool_retry", condition: "loop" },
          { from: "route_loop", to: "finish", condition: "done" },
        ],
      },
    });

    const exec1 = await engine.start("tenant-a", "generic-approval-flow", { requestCode: "F2-1" }, "k-f2-1", "c-f2-1");

    // Attempt 1 fails -> record transient failure -> retry backoff elapsed -> Attempt 2 fails -> Attempt 3 succeeds!
    await expect(engine.advanceStep("tenant-a", exec1.id)).rejects.toThrow("transient_timeout");
    await engine.recordStepFailure("tenant-a", exec1.id, {
      code: "transient_timeout",
      message: "retry 1",
      transient: true,
    });
    advanceClock(500);
    await engine.resumeRetry("tenant-a", exec1.id);

    await expect(engine.advanceStep("tenant-a", exec1.id)).rejects.toThrow("transient_timeout");
    await engine.recordStepFailure("tenant-a", exec1.id, {
      code: "transient_timeout",
      message: "retry 2",
      transient: true,
    });
    advanceClock(1_000);
    const attempt3Running = await engine.resumeRetry("tenant-a", exec1.id);
    expect(attempt3Running.attemptCount).toBe(3);

    const movedToSecond = await engine.advanceStep("tenant-a", exec1.id);
    expect(movedToSecond.currentStep).toBe("tool_second");

    // Attempts 1, 2, 3 all used the EXACT SAME logical idempotency key without attemptCount!
    expect(brokerKeys[0]).toBe(`${exec1.id}:tool_retry:1`);
    expect(brokerKeys[1]).toBe(`${exec1.id}:tool_retry:1`);
    expect(brokerKeys[2]).toBe(`${exec1.id}:tool_retry:1`);

    // Second step uses distinct stepId key; second loop visit to tool_retry gets visitIndex 2!
    await engine.advanceStep("tenant-a", exec1.id); // runs tool_second -> route_loop
    expect(brokerKeys[3]).toBe(`${exec1.id}:tool_second:1`);

    await engine.advanceStep("tenant-a", exec1.id, { conditionResult: "loop" });
    await engine.advanceStep("tenant-a", exec1.id); // visitIndex 2 on tool_retry
    expect(brokerKeys[4]).toBe(`${exec1.id}:tool_retry:2`);

    // Separate execution gets distinct executionId prefix.
    const exec2 = await engine.start("tenant-a", "generic-approval-flow", { requestCode: "F2-2" }, "k-f2-2", "c-f2-2");
    await engine.advanceStep("tenant-a", exec2.id);
    expect(brokerKeys[5]).toBe(`${exec2.id}:tool_retry:1`);
    expect(brokerKeys[5]).not.toBe(brokerKeys[0]);
  });

  it("Finding 3: enforces canonical action digest bindings across payload, toolId, resourceId, and retries, and rejects tampering/non-canonical payloads", async () => {
    // 1. Canonical digest unit properties and fail-closed on non-canonicalizable payloads.
    const d1 = computeCanonicalActionDigest({
      tenantId: "tenant-a",
      executionId: "exec-1",
      workflowId: "wf-1",
      workflowVersion: "1.0.0",
      stepId: "s1",
      toolId: "tool-a",
      resourceId: "res-1",
      actionInput: { b: 2, a: 1 },
    });
    const d2 = computeCanonicalActionDigest({
      tenantId: "tenant-a",
      executionId: "exec-1",
      workflowId: "wf-1",
      workflowVersion: "1.0.0",
      stepId: "s1",
      toolId: "tool-a",
      resourceId: "res-1",
      actionInput: { a: 1, b: 2 },
    });
    expect(d1).toEqual(d2);

    const cyclic: Record<string, unknown> = {};
    cyclic.self = cyclic;
    expect(() =>
      computeCanonicalActionDigest({
        tenantId: "tenant-a",
        executionId: "exec-1",
        workflowId: "wf-1",
        workflowVersion: "1.0.0",
        stepId: "s1",
        actionInput: cyclic,
      })
    ).toThrow("non_canonical_action_payload");

    const withGetter = Object.defineProperty({}, "secret", {
      enumerable: true,
      get() {
        throw new Error("getter_executed");
      },
    });
    expect(() =>
      computeCanonicalActionDigest({
        tenantId: "tenant-a",
        executionId: "exec-1",
        workflowId: "wf-1",
        workflowVersion: "1.0.0",
        stepId: "s1",
        actionInput: withGetter,
      })
    ).toThrow("non_canonical_action_payload");

    // 2. Runtime binding enforcement: tampering payload, resourceId, toolId, or caller actionDigest fails before broker execution.
    const brokerSpy = vi.fn<ToolExecutionBrokerPort["execute"]>(async () => ({
      status: "succeeded",
      mode: "mock",
      output: { outcome: "exported" },
    }));
    const { engine } = setupEngine({
      agentWorker: { executeStep: async () => ({ resourceId: "acct-100", amount: 25 }) },
      toolBroker: { execute: brokerSpy },
    });

    const exec = await engine.start("tenant-a", "generic-approval-flow", { requestCode: "F3-1" }, "k-f3-1", "c-f3-1");
    await engine.advanceStep("tenant-a", exec.id); // ingest -> classify
    await engine.advanceStep("tenant-a", exec.id); // classify -> await_decision

    // Caller-supplied fake actionDigest override must be rejected!
    await expect(
      engine.advanceStep("tenant-a", exec.id, { actionDigest: "a".repeat(64) })
    ).rejects.toThrow("caller_action_digest_mismatch");

    const waitExec = await engine.advanceStep("tenant-a", exec.id);
    expect(waitExec.pendingApprovalMetadata?.toolId).toBe("ledger-export");
    expect(waitExec.pendingApprovalMetadata?.resourceId).toBe("acct-100");
    await engine.resumeAfterApproval("tenant-a", exec.id, "appr-f3", true);

    // Move await_decision -> dispatch_action with original payload
    await engine.advanceStep("tenant-a", exec.id);

    // Attempt to swap payload, resourceId, or toolId at execution step fails BEFORE calling broker!
    await expect(
      engine.advanceStep("tenant-a", exec.id, { stepOutput: { resourceId: "acct-100", amount: 9999 } })
    ).rejects.toThrow("approved_action_binding_mismatch");
    await expect(
      engine.advanceStep("tenant-a", exec.id, { resourceId: "acct-999" })
    ).rejects.toThrow("approved_resource_mismatch");
    await expect(
      engine.advanceStep("tenant-a", exec.id, { toolId: "different-tool" })
    ).rejects.toThrow("approved_tool_mismatch");
    expect(brokerSpy).not.toHaveBeenCalled();

    // Unmodified bound execution succeeds cleanly!
    const done = await engine.advanceStep("tenant-a", exec.id);
    expect(done.status).toBe("completed");
    expect(brokerSpy).toHaveBeenCalledTimes(1);
    expect(brokerSpy.mock.calls[0]?.[0].resourceId).toBe("acct-100");
  });

  it("Finding 4: enforces step, wait, and overall timeouts deterministically and keeps hung async steps non-blocking with CAS protection", async () => {
    // 1. Step timeout & wait timeout enforced deterministically via fake clock.
    const { engine, advanceClock } = setupEngine({
      definitionOverrides: {
        steps: [
          { id: "fast_step", type: "transform", timeoutMs: 2_000 },
          { id: "slow_wait", type: "wait", timeoutMs: 5_000 },
          { id: "finish", type: "end" },
        ],
        transitions: [
          { from: "fast_step", to: "slow_wait" },
          { from: "slow_wait", to: "finish" },
        ],
        timeoutPolicy: {
          maxDurationMs: 60_000,
          maxStepDurationMs: 10_000,
          maxWaitDurationMs: 20_000,
        },
      },
    });

    const eStepExp = await engine.start("tenant-a", "generic-approval-flow", { requestCode: "F4-STEP" }, "k-f4-s", "c-f4-s");
    expect(eStepExp.stepDeadlineAt).toBeDefined();
    advanceClock(2_500);
    await expect(engine.advanceStep("tenant-a", eStepExp.id)).rejects.toThrow("step_timeout_expired");
    const stepExpRec = await engine.getExecution("tenant-a", eStepExp.id);
    expect(stepExpRec?.status).toBe("expired");
    expect(stepExpRec?.stepExecutions?.[0]?.state).toBe("timed_out");

    const eWaitExp = await engine.start("tenant-a", "generic-approval-flow", { requestCode: "F4-WAIT" }, "k-f4-w", "c-f4-w");
    await engine.advanceStep("tenant-a", eWaitExp.id); // -> slow_wait
    const waiting = await engine.advanceStep("tenant-a", eWaitExp.id); // -> waiting_external
    expect(waiting.waitDeadlineAt).toBeDefined();
    advanceClock(5_500);
    await expect(
      engine.resumeFromWait("tenant-a", eWaitExp.id, { eventId: "evt-late", waitToken: waiting.waitToken })
    ).rejects.toThrow("wait_timeout_expired");
    expect((await engine.getExecution("tenant-a", eWaitExp.id))?.status).toBe("expired");

    // 2. Two-phase non-blocking lock + CAS protection: hung agentWorker yields lock so concurrent cancel/enforceTimeout finishes immediately and late resolution cannot overwrite!
    let resolveHungWorker!: (val: Readonly<Record<string, unknown>>) => void;
    let sawAbortSignal = false;
    const hungWorker: WorkflowAgentWorkerPort = {
      executeStep({ abortSignal }) {
        abortSignal?.addEventListener("abort", () => {
          sawAbortSignal = true;
        });
        return new Promise((resolve) => {
          resolveHungWorker = resolve;
        });
      },
    };
    const { engine: raceEngine, advanceClock: advanceRaceClock } = setupEngine({
      agentWorker: hungWorker,
      definitionOverrides: {
        steps: [
          { id: "hung_agent", type: "agent", timeoutMs: 5_000 },
          { id: "finish", type: "end" },
        ],
        transitions: [{ from: "hung_agent", to: "finish" }],
      },
    });
    const raceExec = await raceEngine.start("tenant-a", "generic-approval-flow", { requestCode: "F4-RACE" }, "k-f4-r", "c-f4-r");
    const pendingAdvance = raceEngine.advanceStep("tenant-a", raceExec.id);
    // Allow Phase 1 microtask to start external call and drop lock
    await new Promise((r) => setTimeout(r, 15));

    advanceRaceClock(6_000);
    // enforceTimeout acquires execution lock without deadlocking!
    const timedOut = await raceEngine.enforceTimeout("tenant-a", raceExec.id);
    expect(timedOut.status).toBe("expired");

    // Hung worker finally resolves after expiry -> Phase 3 must reject late overwrite!
    resolveHungWorker({ result: "too_late" });
    await expect(pendingAdvance).rejects.toThrow("execution_expired_during_step");
    expect((await raceEngine.getExecution("tenant-a", raceExec.id))?.status).toBe("expired");

    // 3. Real short step timeout aborts signal cleanly without hanging.
    const { engine: realTimerEngine } = setupEngine({
      agentWorker: {
        executeStep({ abortSignal }) {
          abortSignal?.addEventListener("abort", () => {
            sawAbortSignal = true;
          });
          return new Promise(() => undefined);
        },
      },
      definitionOverrides: {
        steps: [
          { id: "short_agent", type: "agent", timeoutMs: 25 },
          { id: "finish", type: "end" },
        ],
        transitions: [{ from: "short_agent", to: "finish" }],
      },
    });
    const shortExec = await realTimerEngine.start("tenant-a", "generic-approval-flow", { requestCode: "F4-REAL" }, "k-f4-real", "c-f4-real");
    await expect(realTimerEngine.advanceStep("tenant-a", shortExec.id)).rejects.toThrow("step_timeout_expired");
    expect(sawAbortSignal).toBe(true);
    expect((await realTimerEngine.getExecution("tenant-a", shortExec.id))?.status).toBe("expired");
  });

  it("Finding 5: treats injected WorkflowStatePort as single authoritative atomic CAS store with zero dual-write local mirror", async () => {
    const customRows = new Map<string, WorkflowExecution>();
    const idemIndex = new Map<string, string>();
    let failWrites = false;
    const customState: WorkflowStatePort = {
      async create(execution) {
        if (failWrites) throw new Error("custom_store_write_failed");
        customRows.set(`${execution.tenantId}\0${execution.id}`, JSON.parse(JSON.stringify(execution)));
        if (execution.idempotencyKey) {
          idemIndex.set(`${execution.tenantId}\0${execution.idempotencyKey}`, execution.id);
        }
      },
      async get(tenantId, executionId) {
        const hit = customRows.get(`${tenantId}\0${executionId}`);
        return hit ? JSON.parse(JSON.stringify(hit)) : undefined;
      },
      async update(tenantId, executionId, patch) {
        if (failWrites) throw new Error("custom_store_update_failed");
        const key = `${tenantId}\0${executionId}`;
        const existing = customRows.get(key);
        if (!existing) throw new Error("execution_not_found");
        customRows.set(key, { ...existing, ...JSON.parse(JSON.stringify(patch)) });
      },
      async findByIdempotencyKey(tenantId, idempotencyKey) {
        const execId = idemIndex.get(`${tenantId}\0${idempotencyKey}`);
        if (!execId) return undefined;
        const hit = customRows.get(`${tenantId}\0${execId}`);
        return hit ? JSON.parse(JSON.stringify(hit)) : undefined;
      },
      async compareAndSwapUpdate(tenantId, executionId, expectedVersion, nextState) {
        if (failWrites) throw new Error("custom_store_cas_failed");
        const key = `${tenantId}\0${executionId}`;
        const existing = customRows.get(key);
        if (!existing) throw new Error("execution_not_found");
        if ((existing.version ?? 1) !== expectedVersion) {
          throw new Error("version_conflict");
        }
        const stored = {
          ...JSON.parse(JSON.stringify(nextState)),
          tenantId,
          id: executionId,
          version: expectedVersion + 1,
        };
        customRows.set(key, stored);
        return JSON.parse(JSON.stringify(stored));
      },
    };

    const { engine } = setupEngine({ workflowState: customState });
    const started = await engine.startExecution({
      tenantId: "tenant-a",
      workflowId: "generic-approval-flow",
      input: { requestCode: "F5-1" },
      idempotencyKey: "k-f5-1",
      correlationId: "c-f5-1",
    });

    // Idempotency replay succeeds directly via authoritative custom store!
    const replayed = await engine.startExecution({
      tenantId: "tenant-a",
      workflowId: "generic-approval-flow",
      input: { requestCode: "F5-1" },
      idempotencyKey: "k-f5-1",
      correlationId: "c-f5-1",
    });
    expect(replayed.idempotentReplay).toBe(true);
    expect(replayed.execution.id).toBe(started.execution.id);

    // Failing CAS write in custom store fails closed before returning success.
    failWrites = true;
    await expect(engine.advanceStep("tenant-a", started.execution.id)).rejects.toThrow("custom_store_cas_failed");
    failWrites = false;

    // Stale expectedVersion against the live record (WITHOUT deleting record!) fails closed with version_conflict.
    const key = `tenant-a\0${started.execution.id}`;
    const staleRow = await customState.get("tenant-a", started.execution.id);
    expect(staleRow).toBeDefined();
    await customState.compareAndSwapUpdate("tenant-a", started.execution.id, staleRow!.version!, {
      ...(staleRow! as never),
    });
    await expect(
      customState.compareAndSwapUpdate("tenant-a", started.execution.id, staleRow!.version!, {
        ...(staleRow! as never),
      })
    ).rejects.toThrow("version_conflict");

    // Direct deletion in injected store immediately hides record from engine (proving zero fallback mirror!).
    customRows.delete(key);
    expect(await engine.getExecution("tenant-a", started.execution.id)).toBeUndefined();
    await expect(engine.advanceStep("tenant-a", started.execution.id)).rejects.toThrow("execution_not_found");
  });

  it("Finding 6: tracks side-effect lifecycle and builds reverse-order scoped compensationPlan strictly for completed reversible steps", async () => {
    const toolCalls: string[] = [];
    let holdTool2!: () => void;
    const broker: ToolExecutionBrokerPort = {
      async execute(req) {
        toolCalls.push(req.toolId);
        if (req.toolId === "fail-tool") {
          return { status: "failed", mode: "mock", reasonCode: "tool_hard_failure" };
        }
        if (req.toolId === "hang-tool") {
          await new Promise<void>((resolve) => {
            holdTool2 = resolve;
          });
        }
        return { status: "succeeded", mode: "mock", output: { outcome: "done" } };
      },
    };

    const { engine } = setupEngine({
      toolBroker: broker,
      definitionOverrides: {
        steps: [
          {
            id: "step_tool_1",
            type: "tool",
            targetRef: "ok-tool-1",
            idempotencyStrategy: "idempotency_key",
            compensationHook: { reversible: true, compensationStepRef: "undo_tool_1" },
          },
          {
            id: "step_tool_non_rev",
            type: "tool",
            targetRef: "ok-tool-nonrev",
            idempotencyStrategy: "idempotency_key",
            compensationHook: { reversible: false, compensationStepRef: "no_op" },
          },
          {
            id: "step_tool_2",
            type: "tool",
            targetRef: "ok-tool-2",
            idempotencyStrategy: "idempotency_key",
            compensationHook: { reversible: true, compensationStepRef: "undo_tool_2" },
          },
          {
            id: "step_tool_hang",
            type: "tool",
            targetRef: "hang-tool",
            idempotencyStrategy: "idempotency_key",
            compensationHook: { reversible: true, compensationStepRef: "undo_hang_tool" },
          },
          { id: "finish", type: "end" },
        ],
        transitions: [
          { from: "step_tool_1", to: "step_tool_non_rev" },
          { from: "step_tool_non_rev", to: "step_tool_2" },
          { from: "step_tool_2", to: "step_tool_hang" },
          { from: "step_tool_hang", to: "finish" },
        ],
      },
    });

    // 1. Entered-only reversible step never compensates when cancelled before execution.
    const enteredOnly = await engine.start("tenant-a", "generic-approval-flow", { requestCode: "F6-1" }, "k-f6-1", "c-f6-1");
    const cEntered = await engine.cancel("tenant-a", enteredOnly.id, "cancel_before_any_effect");
    expect(cEntered.compensationPlan).toBeUndefined();

    // 2. Complete tool_1, tool_non_rev, tool_2 -> enter & start tool_hang in flight -> cancel while tool_hang is in-flight!
    const exec = await engine.start("tenant-a", "generic-approval-flow", { requestCode: "F6-2" }, "k-f6-2", "c-f6-2");
    await engine.advanceStep("tenant-a", exec.id); // step_tool_1 completed -> step_tool_non_rev entered
    await engine.advanceStep("tenant-a", exec.id); // step_tool_non_rev completed -> step_tool_2 entered
    await engine.advanceStep("tenant-a", exec.id); // step_tool_2 completed -> step_tool_hang entered

    const pendingHang = engine.advanceStep("tenant-a", exec.id);
    await new Promise((r) => setTimeout(r, 15));

    const cancelledMidFlight = await engine.cancel("tenant-a", exec.id, "cancel_while_hang_in_flight");
    holdTool2();
    await expect(pendingHang).rejects.toThrow("concurrent_state_change:cancelled");

    // Reverse completion order: step_tool_2 first (order: 1), step_tool_1 second (order: 2).
    // Non-reversible step_tool_non_rev and in-flight step_tool_hang MUST NOT appear!
    expect(cancelledMidFlight.compensationPlan).toEqual([
      {
        tenantId: "tenant-a",
        executionId: exec.id,
        stepId: "step_tool_2",
        visitIndex: 1,
        compensationStepRef: "undo_tool_2",
        reversible: true,
        order: 1,
        status: "pending_hook",
      },
      {
        tenantId: "tenant-a",
        executionId: exec.id,
        stepId: "step_tool_1",
        visitIndex: 1,
        compensationStepRef: "undo_tool_1",
        reversible: true,
        order: 2,
        status: "pending_hook",
      },
    ]);

    // Repeated cancellation returns the already-cancelled state idempotently without duplicating compensation plan.
    const dupCancel = await engine.cancel("tenant-a", exec.id, "dup_cancel");
    expect(dupCancel.status).toBe("cancelled");
    expect(dupCancel.version).toBe(cancelledMidFlight.version);
    expect(dupCancel.compensationPlan).toEqual(cancelledMidFlight.compensationPlan);

    // 3. Failed reversible step does NOT enter compensation plan.
    const { engine: failCompEngine } = setupEngine({
      toolBroker: broker,
      definitionOverrides: {
        steps: [
          {
            id: "failing_rev_step",
            type: "tool",
            targetRef: "fail-tool",
            idempotencyStrategy: "idempotency_key",
            compensationHook: { reversible: true, compensationStepRef: "undo_fail" },
          },
          { id: "finish", type: "end" },
        ],
        transitions: [{ from: "failing_rev_step", to: "finish" }],
      },
    });
    const fExec = await failCompEngine.start("tenant-a", "generic-approval-flow", { requestCode: "F6-3" }, "k-f6-3", "c-f6-3");
    await expect(failCompEngine.advanceStep("tenant-a", fExec.id)).rejects.toThrow("tool_hard_failure");
    const cAfterFail = await failCompEngine.cancel("tenant-a", fExec.id, "cancel_after_fail");
    expect(cAfterFail.compensationPlan).toBeUndefined();
  });
});


describe("M1-07 Corrective Cycle 2 Blocking Security & Correctness Suites (Findings 1-4)", () => {
  it("Cycle 2 Finding 1: fails closed when agent step runs without configured worker across direct, resume, and retry paths", async () => {
    // 1. Direct agent execution without agentWorker fails closed, marks step failed, records zero compensation.
    const { engine: noAgentEngine, workflowState } = setupEngine({
      definitionOverrides: {
        steps: [
          {
            id: "extract",
            type: "agent",
            targetRef: "extractor-agent",
            idempotencyStrategy: "read_only",
            compensationHook: { reversible: true, compensationStepRef: "undo_extract" },
          },
          { id: "finish", type: "end" },
        ],
        transitions: [{ from: "extract", to: "finish" }],
      },
    });
    const execDirect = await noAgentEngine.start(
      "tenant-a",
      "generic-approval-flow",
      { requestCode: "C2F1-1" },
      "k-c2f1-1",
      "c-c2f1-1"
    );
    await expect(noAgentEngine.advanceStep("tenant-a", execDirect.id)).rejects.toThrow(
      "agent_worker_not_configured"
    );

    const persisted = await workflowState.get("tenant-a", execDirect.id);
    expect(persisted?.status).toBe("failed");
    expect(persisted?.sanitizedFailure?.code).toBe("agent_worker_not_configured");
    expect(persisted?.stepExecutions?.[0]?.stepId).toBe("extract");
    expect(persisted?.stepExecutions?.[0]?.state).toBe("failed");
    expect(persisted?.stepExecutions?.[0]?.sideEffectStatus).toBe("none");
    expect(persisted?.compensationPlan).toBeUndefined();

    // 2. Reaching agent step after wait/resume without agentWorker ALSO fails closed cleanly.
    const { engine: waitThenAgentEngine } = setupEngine({
      definitionOverrides: {
        steps: [
          { id: "wait_gate", type: "wait" },
          { id: "extract", type: "agent", targetRef: "extractor-agent" },
          { id: "finish", type: "end" },
        ],
        transitions: [
          { from: "wait_gate", to: "extract" },
          { from: "extract", to: "finish" },
        ],
      },
    });
    const execWait = await waitThenAgentEngine.start(
      "tenant-a",
      "generic-approval-flow",
      { requestCode: "C2F1-2" },
      "k-c2f1-2",
      "c-c2f1-2"
    );
    const waiting = await waitThenAgentEngine.advanceStep("tenant-a", execWait.id);
    await waitThenAgentEngine.resumeFromWait("tenant-a", execWait.id, {
      eventId: "evt-c2f1",
      waitToken: waiting.waitToken,
    });
    await waitThenAgentEngine.advanceStep("tenant-a", execWait.id); // wait_gate -> extract
    await expect(waitThenAgentEngine.advanceStep("tenant-a", execWait.id)).rejects.toThrow(
      "agent_worker_not_configured"
    );
    expect((await waitThenAgentEngine.getExecution("tenant-a", execWait.id))?.status).toBe("failed");

    // 3. Configured agent worker executes normally and allows reversible compensation on subsequent cancel.
    const { engine: withAgentEngine } = setupEngine({
      agentWorker: { async executeStep() { return { outcome: "ok" }; } },
      definitionOverrides: {
        steps: [
          {
            id: "extract",
            type: "agent",
            targetRef: "extractor-agent",
            compensationHook: { reversible: true, compensationStepRef: "undo_extract" },
          },
          { id: "wait_after", type: "wait" },
          { id: "finish", type: "end" },
        ],
        transitions: [
          { from: "extract", to: "wait_after" },
          { from: "wait_after", to: "finish" },
        ],
      },
    });
    const okExec = await withAgentEngine.start(
      "tenant-a",
      "generic-approval-flow",
      { requestCode: "C2F1-3" },
      "k-c2f1-3",
      "c-c2f1-3"
    );
    const moved = await withAgentEngine.advanceStep("tenant-a", okExec.id);
    expect(moved.currentStep).toBe("wait_after");
    expect(moved.stepExecutions?.[0]?.state).toBe("completed");
    expect(moved.stepExecutions?.[0]?.sideEffectStatus).toBe("completed");
  });

  it("Cycle 2 Finding 2: refuses notification, human_task, and unknown step execution without falling back to completion or creating compensation", async () => {
    const agentSpy = vi.fn<WorkflowAgentWorkerPort["executeStep"]>(async () => ({ ok: true }));
    const brokerSpy = vi.fn<ToolExecutionBrokerPort["execute"]>(async () => ({
      status: "succeeded",
      mode: "mock",
      output: { outcome: "done" },
    }));

    // 1. Notification step fails closed without completing, calling workers/brokers, or adding compensation.
    const { engine: notifyEngine } = setupEngine({
      agentWorker: { executeStep: agentSpy },
      toolBroker: { execute: brokerSpy },
      definitionOverrides: {
        steps: [
          {
            id: "send_notice",
            type: "notification",
            compensationHook: { reversible: true, compensationStepRef: "undo_notice" },
          },
          { id: "finish", type: "end" },
        ],
        transitions: [{ from: "send_notice", to: "finish" }],
      },
    });
    const nExec = await notifyEngine.start(
      "tenant-a",
      "generic-approval-flow",
      { requestCode: "C2F2-1" },
      "k-c2f2-1",
      "c-c2f2-1"
    );
    await expect(notifyEngine.advanceStep("tenant-a", nExec.id)).rejects.toThrow(
      "unsupported_step_execution:notification_execution_not_supported:send_notice"
    );
    const nState = await notifyEngine.getExecution("tenant-a", nExec.id);
    expect(nState?.status).toBe("failed");
    expect(nState?.stepExecutions?.[0]?.state).toBe("failed");
    expect(nState?.stepExecutions?.[0]?.sideEffectStatus).toBe("none");
    expect(nState?.compensationPlan).toBeUndefined();

    // 2. Human-task step fails closed cleanly without calling workers/brokers or fabricating completion.
    const { engine: taskEngine } = setupEngine({
      agentWorker: { executeStep: agentSpy },
      toolBroker: { execute: brokerSpy },
      definitionOverrides: {
        steps: [
          {
            id: "manual_task",
            type: "human_task",
            compensationHook: { reversible: true, compensationStepRef: "undo_task" },
          },
          { id: "finish", type: "end" },
        ],
        transitions: [{ from: "manual_task", to: "finish" }],
      },
    });
    const tExec = await taskEngine.start(
      "tenant-a",
      "generic-approval-flow",
      { requestCode: "C2F2-2" },
      "k-c2f2-2",
      "c-c2f2-2"
    );
    await expect(taskEngine.advanceStep("tenant-a", tExec.id)).rejects.toThrow(
      "unsupported_step_execution:human_task_execution_not_supported:manual_task"
    );
    const tState = await taskEngine.getExecution("tenant-a", tExec.id);
    expect(tState?.status).toBe("failed");
    expect(tState?.stepExecutions?.[0]?.state).toBe("failed");
    expect(tState?.stepExecutions?.[0]?.sideEffectStatus).toBe("none");
    expect(tState?.compensationPlan).toBeUndefined();
    expect(agentSpy).not.toHaveBeenCalled();
    expect(brokerSpy).not.toHaveBeenCalled();

    // 3. Unknown runtime step type fails closed cleanly (tampered custom definition lookup).
    const baseDef = makeBaseDefinition({
      status: "approved",
      steps: [
        { id: "wait_ok", type: "wait" },
        { id: "finish", type: "end" },
      ],
      transitions: [{ from: "wait_ok", to: "finish" }],
    });
    const validated = validateWorkflowDefinition(baseDef);
    const tamperedDef = {
      ...validated,
      steps: [
        { ...validated.steps[0]!, type: "bogus_step_type" as never },
        validated.steps[1]!,
      ],
    };
    const unknownEngine = new ManagedWorkflowEngine({
      definitionRegistry: { get: () => tamperedDef },
      approvalVerifier: createBindingAwareVerifier(),
    });
    const uExec = await unknownEngine.start(
      "tenant-a",
      "generic-approval-flow",
      { requestCode: "C2F2-3" },
      "k-c2f2-3",
      "c-c2f2-3"
    );
    await expect(unknownEngine.advanceStep("tenant-a", uExec.id)).rejects.toThrow(
      "unsupported_step_execution:unsupported_step_type:bogus_step_type"
    );

    // 4. Legitimate wait/resume remains intact alongside these strict refusals.
    const { engine: waitEngine } = setupEngine({
      definitionOverrides: {
        steps: [
          { id: "wait_ok", type: "wait" },
          { id: "finish", type: "end" },
        ],
        transitions: [{ from: "wait_ok", to: "finish" }],
      },
    });
    const wExec = await waitEngine.start(
      "tenant-a",
      "generic-approval-flow",
      { requestCode: "C2F2-4" },
      "k-c2f2-4",
      "c-c2f2-4"
    );
    const wWaiting = await waitEngine.advanceStep("tenant-a", wExec.id);
    await waitEngine.resumeFromWait("tenant-a", wExec.id, { eventId: "evt-ok-wait", waitToken: wWaiting.waitToken });
    const wDone = await waitEngine.advanceStep("tenant-a", wExec.id, { stepOutput: { outcome: "resumed_ok" } });
    expect(wDone.status).toBe("completed");
  });

  it("Cycle 2 Finding 3: enforces genuinely atomic CAS across two competing ManagedWorkflowEngine instances and rejects incomplete state adapters", async () => {
    // 1. Adapters lacking compareAndSwapUpdate or findByIdempotencyKey fail closed at construction.
    const noCasAdapter = {
      async create() {},
      async get() { return undefined; },
      async update() {},
      async findByIdempotencyKey() { return undefined; },
    } as unknown as WorkflowStatePort;
    expect(
      () =>
        new ManagedWorkflowEngine({
          definitionRegistry: new InMemoryWorkflowDefinitionRegistry(),
          workflowState: noCasAdapter,
        })
    ).toThrow("workflow_state_missing_required_atomic_capabilities");

    const noIdemAdapter = {
      async create() {},
      async get() { return undefined; },
      async update() {},
      async compareAndSwapUpdate() {
        throw new Error("unused");
      },
    } as unknown as WorkflowStatePort;
    expect(
      () =>
        new ManagedWorkflowEngine({
          definitionRegistry: new InMemoryWorkflowDefinitionRegistry(),
          workflowState: noIdemAdapter,
        })
    ).toThrow("workflow_state_missing_required_atomic_capabilities");

    // 2. Two independent ManagedWorkflowEngine instances sharing ONE InMemoryWorkflowState adapter.
    let nowMs = 1_765_600_000_000;
    const sharedState = new InMemoryWorkflowState(() => new Date(nowMs).toISOString());
    const sharedRegistry = new InMemoryWorkflowDefinitionRegistry();
    sharedRegistry.register(
      makeBaseDefinition({
        status: "approved",
        steps: [
          { id: "step1", type: "transform" },
          { id: "step2", type: "transform" },
          { id: "finish", type: "end" },
        ],
        transitions: [
          { from: "step1", to: "step2" },
          { from: "step2", to: "finish" },
        ],
      })
    );

    const engineA = new ManagedWorkflowEngine({
      definitionRegistry: sharedRegistry,
      workflowState: sharedState,
      idempotencyStore: new InMemoryIdempotencyStore(),
      nowMsProvider: () => nowMs,
      idGenerator: () => `engA-${Math.random().toString(16).slice(2, 10)}`,
    });
    const engineB = new ManagedWorkflowEngine({
      definitionRegistry: sharedRegistry,
      workflowState: sharedState,
      idempotencyStore: new InMemoryIdempotencyStore(),
      nowMsProvider: () => nowMs,
      idGenerator: () => `engB-${Math.random().toString(16).slice(2, 10)}`,
    });

    // Duplicate idempotency creation across two engines with separate idempotencyStores produces ONE execution!
    const [createA, createB] = await Promise.all([
      engineA.startExecution({
        tenantId: "tenant-a",
        workflowId: "generic-approval-flow",
        input: { requestCode: "SHARED-1" },
        idempotencyKey: "k-shared-1",
        correlationId: "c-shared-1",
      }),
      engineB.startExecution({
        tenantId: "tenant-a",
        workflowId: "generic-approval-flow",
        input: { requestCode: "SHARED-1" },
        idempotencyKey: "k-shared-1",
        correlationId: "c-shared-1",
      }),
    ]);
    expect(createA.execution.id).toBe(createB.execution.id);
    const execId = createA.execution.id;

    // Different input on the same idempotencyKey across engineB fails closed with idempotency_conflict!
    await expect(
      engineB.startExecution({
        tenantId: "tenant-a",
        workflowId: "generic-approval-flow",
        input: { requestCode: "TAMPERED" },
        idempotencyKey: "k-shared-1",
        correlationId: "c-shared-2",
      })
    ).rejects.toThrow("idempotency_conflict");

    // 3. Competing CAS race from same version on engineA vs engineB:
    // Pause both right after state.get inside a wrapped sharedState so both read exact same version before CAS!
    let barrierResolve!: () => void;
    let getCountForRace = 0;
    let gateGets = false;
    const barrierPromise = new Promise<void>((resolve) => {
      barrierResolve = resolve;
    });
    const racySharedState: WorkflowStatePort = {
      create: (ex) => sharedState.create(ex),
      findByIdempotencyKey: (t, k) => sharedState.findByIdempotencyKey(t, k),
      update: (t, id, p) => sharedState.update(t, id, p),
      compareAndSwapUpdate: (t, id, ev, ns) => sharedState.compareAndSwapUpdate(t, id, ev, ns),
      async get(t, id) {
        const res = await sharedState.get(t, id);
        if (gateGets && id === execId) {
          getCountForRace++;
          if (getCountForRace === 2) {
            gateGets = false;
            barrierResolve();
          }
          await barrierPromise;
        }
        return res;
      },
    };
    const raceEngine1 = new ManagedWorkflowEngine({
      definitionRegistry: sharedRegistry,
      workflowState: racySharedState,
      idempotencyStore: new InMemoryIdempotencyStore(),
      nowMsProvider: () => nowMs,
    });
    const raceEngine2 = new ManagedWorkflowEngine({
      definitionRegistry: sharedRegistry,
      workflowState: racySharedState,
      idempotencyStore: new InMemoryIdempotencyStore(),
      nowMsProvider: () => nowMs,
    });

    gateGets = true;
    const [adv1, adv2] = await Promise.allSettled([
      raceEngine1.advanceStep("tenant-a", execId),
      raceEngine2.advanceStep("tenant-a", execId),
    ]);
    const fulfilled = [adv1, adv2].filter((r) => r.status === "fulfilled");
    const rejected = [adv1, adv2].filter((r) => r.status === "rejected");
    expect(fulfilled).toHaveLength(1);
    expect(rejected).toHaveLength(1);
    expect(String((rejected[0] as PromiseRejectedResult).reason)).toContain("version_conflict");

    const afterRace = await sharedState.get("tenant-a", execId);
    expect(afterRace?.version).toBe(createA.execution.version + 1);
    expect(afterRace?.currentStep).toBe("step2");
    // Tenant B still isolated across shared adapter.
    expect(await raceEngine2.getExecution("tenant-b", execId)).toBeUndefined();
  });

  it("Cycle 2 Finding 4: aborts cooperative active agent workers on cancel, handles repeated cancel idempotently, prevents late overwrite, and guards cleanup across newer executions", async () => {
    // 1. Explicit cancellation aborts cooperative worker signal and prevents completion/compensation records.
    let workerStartedResolve!: () => void;
    const workerStarted = new Promise<void>((resolve) => {
      workerStartedResolve = resolve;
    });
    let workerStoppedOnAbortResolve!: () => void;
    const workerStoppedOnAbort = new Promise<void>((resolve) => {
      workerStoppedOnAbortResolve = resolve;
    });
    let observedAbortSignal: AbortSignal | undefined;

    const { engine } = setupEngine({
      agentWorker: {
        executeStep({ abortSignal }) {
          observedAbortSignal = abortSignal;
          workerStartedResolve();
          return new Promise((resolve) => {
            abortSignal?.addEventListener("abort", () => {
              workerStoppedOnAbortResolve();
              resolve({ latePayload: "should_not_persist" });
            });
          });
        },
      },
      definitionOverrides: {
        steps: [
          {
            id: "coop_agent",
            type: "agent",
            compensationHook: { reversible: true, compensationStepRef: "undo_coop" },
          },
          { id: "finish", type: "end" },
        ],
        transitions: [{ from: "coop_agent", to: "finish" }],
      },
    });

    const exec = await engine.start("tenant-a", "generic-approval-flow", { requestCode: "C2F4-1" }, "k-c2f4-1", "c-c2f4-1");
    const inFlightAdvance = engine.advanceStep("tenant-a", exec.id);
    await workerStarted;

    // Cross-tenant cancel attempt must fail without aborting tenant-a's active worker!
    await expect(engine.cancel("tenant-b", exec.id, "wrong_tenant")).rejects.toThrow("execution_not_found");
    expect(observedAbortSignal?.aborted).toBe(false);

    // Valid tenant-a cancel aborts cooperative worker, marks cancelled, creates zero compensation!
    const cancelled = await engine.cancel("tenant-a", exec.id, "user_requested_stop");
    await workerStoppedOnAbort;
    expect(observedAbortSignal?.aborted).toBe(true);
    expect(cancelled.status).toBe("cancelled");
    expect(cancelled.compensationPlan).toBeUndefined();

    // Late resolution from aborted worker fails Phase 3 CAS check and cannot overwrite cancelled state.
    await expect(inFlightAdvance).rejects.toThrow("concurrent_state_change:cancelled");
    const afterLateResolve = await engine.getExecution("tenant-a", exec.id);
    expect(afterLateResolve?.status).toBe("cancelled");
    expect(afterLateResolve?.version).toBe(cancelled.version);

    // Repeated cancellation returns already-cancelled record idempotently without mutating state.
    const repeatedCancel = await engine.cancel("tenant-a", exec.id, "duplicate_cancel");
    expect(repeatedCancel.status).toBe("cancelled");
    expect(repeatedCancel.version).toBe(cancelled.version);

    // 2. Aborted worker that rejects late also cannot overwrite cancelled state.
    let rejectLateWorker!: (err: Error) => void;
    let rejectStartedResolve!: () => void;
    const rejectStarted = new Promise<void>((r) => { rejectStartedResolve = r; });
    const { engine: rejEngine } = setupEngine({
      agentWorker: {
        executeStep() {
          rejectStartedResolve();
          return new Promise((_, reject) => {
            rejectLateWorker = reject;
          });
        },
      },
      definitionOverrides: {
        steps: [
          { id: "rej_agent", type: "agent" },
          { id: "finish", type: "end" },
        ],
        transitions: [{ from: "rej_agent", to: "finish" }],
      },
    });
    const rExec = await rejEngine.start("tenant-a", "generic-approval-flow", { requestCode: "C2F4-2" }, "k-c2f4-2", "c-c2f4-2");
    const rAdvance = rejEngine.advanceStep("tenant-a", rExec.id);
    await rejectStarted;
    const rCancelled = await rejEngine.cancel("tenant-a", rExec.id, "cancel_before_reject");
    rejectLateWorker(new Error("aborted_worker_error"));
    await expect(rAdvance).rejects.toThrow("concurrent_state_change:cancelled");
    expect((await rejEngine.getExecution("tenant-a", rExec.id))?.version).toBe(rCancelled.version);

    // 3. Race between enforceTimeout and explicit cancel produces one consistent terminal state & aborts worker.
    let raceAbortSignal: AbortSignal | undefined;
    let raceWorkerStartResolve!: () => void;
    const raceWorkerStart = new Promise<void>((r) => { raceWorkerStartResolve = r; });
    const { engine: raceTimeoutEngine, advanceClock } = setupEngine({
      agentWorker: {
        executeStep({ abortSignal }) {
          raceAbortSignal = abortSignal;
          raceWorkerStartResolve();
          return new Promise(() => undefined);
        },
      },
      definitionOverrides: {
        steps: [
          { id: "race_agent", type: "agent", timeoutMs: 5_000 },
          { id: "finish", type: "end" },
        ],
        transitions: [{ from: "race_agent", to: "finish" }],
      },
    });
    const tRaceExec = await raceTimeoutEngine.start("tenant-a", "generic-approval-flow", { requestCode: "C2F4-3" }, "k-c2f4-3", "c-c2f4-3");
    const tAdvance = raceTimeoutEngine.advanceStep("tenant-a", tRaceExec.id);
    tAdvance.catch(() => undefined);
    await raceWorkerStart;
    advanceClock(6_000);
    const [timeoutOutcome, cancelOutcome] = await Promise.allSettled([
      raceTimeoutEngine.enforceTimeout("tenant-a", tRaceExec.id),
      raceTimeoutEngine.cancel("tenant-a", tRaceExec.id, "race_cancel"),
    ]);
    expect(raceAbortSignal?.aborted).toBe(true);
    expect([timeoutOutcome.status, cancelOutcome.status].filter((s) => s === "fulfilled")).toHaveLength(1);
    expect(["expired", "cancelled"]).toContain((await raceTimeoutEngine.getExecution("tenant-a", tRaceExec.id))?.status);

    // 4. Old worker's late settlement cleanup cannot remove a newer execution's active AbortController!
    const signalsByVisit: AbortSignal[] = [];
    let settleVisit1!: () => void;
    let visit1StartedResolve!: () => void;
    const visit1Started = new Promise<void>((r) => { visit1StartedResolve = r; });
    let visit2StartedResolve!: () => void;
    const visit2Started = new Promise<void>((r) => { visit2StartedResolve = r; });
    let callNum = 0;

    const { engine: cleanupGuardEngine, advanceClock: advanceCleanupClock } = setupEngine({
      agentWorker: {
        executeStep({ abortSignal }) {
          callNum++;
          if (abortSignal) signalsByVisit.push(abortSignal);
          if (callNum === 1) {
            visit1StartedResolve();
            return new Promise((resolve) => {
              settleVisit1 = () => resolve({ outcome: "v1_late" });
            });
          }
          visit2StartedResolve();
          return new Promise(() => undefined);
        },
      },
      definitionOverrides: {
        allowCycles: true,
        steps: [
          { id: "loop_agent", type: "agent", idempotencyStrategy: "read_only" },
          { id: "finish", type: "end" },
        ],
        transitions: [
          { from: "loop_agent", to: "finish" },
        ],
      },
    });
    const gExec = await cleanupGuardEngine.start("tenant-a", "generic-approval-flow", { requestCode: "C2F4-4" }, "k-c2f4-4", "c-c2f4-4");
    const firstRun = cleanupGuardEngine.advanceStep("tenant-a", gExec.id);
    firstRun.catch(() => undefined);
    await visit1Started;

    // Force retry while attempt 1 worker is still unresolved in memory, registering attempt 2's active controller on same key.
    await cleanupGuardEngine.recordStepFailure("tenant-a", gExec.id, {
      code: "transient_timeout",
      message: "hung visit replaced",
      transient: true,
    });
    advanceCleanupClock(500);
    await cleanupGuardEngine.resumeRetry("tenant-a", gExec.id);
    const secondRun = cleanupGuardEngine.advanceStep("tenant-a", gExec.id);
    secondRun.catch(() => undefined);
    await visit2Started;

    // Now attempt 1 settles late — its finally cleanup MUST NOT delete attempt 2's active controller!
    settleVisit1();
    await expect(firstRun).rejects.toThrow("concurrent_state_change");
    expect(signalsByVisit[1]?.aborted).toBe(false);

    // Cancelling now MUST still abort attempt 2's active controller!
    await cleanupGuardEngine.cancel("tenant-a", gExec.id, "cancel_attempt_2");
    expect(signalsByVisit[1]?.aborted).toBe(true);
  });
});


describe("M1-07 Corrective Cycle 3 Final Concurrency, Cancellation & Exception Suites (Findings 1-3)", () => {
  it("Cycle 3 Finding 1 Test A & B: prevents duplicate execution of an already-started agent or tool step within one engine and across competing engines", async () => {
    let releaseAgent!: (val: Readonly<Record<string, unknown>>) => void;
    let agentStartedResolve!: () => void;
    const agentStarted = new Promise<void>((r) => { agentStartedResolve = r; });
    const agentSpy = vi.fn<WorkflowAgentWorkerPort["executeStep"]>(() => {
      agentStartedResolve();
      return new Promise((resolve) => {
        releaseAgent = resolve;
      });
    });

    const sharedState = new InMemoryWorkflowState();
    const sharedRegistry = new InMemoryWorkflowDefinitionRegistry();
    sharedRegistry.register(
      makeBaseDefinition({
        status: "approved",
        steps: [
          { id: "run_agent", type: "agent", targetRef: "agent-a", idempotencyStrategy: "read_only" },
          { id: "run_tool", type: "tool", targetRef: "tool-a", idempotencyStrategy: "idempotency_key" },
          { id: "finish", type: "end" },
        ],
        transitions: [
          { from: "run_agent", to: "run_tool" },
          { from: "run_tool", to: "finish" },
        ],
      })
    );

    const engineA = new ManagedWorkflowEngine({
      definitionRegistry: sharedRegistry,
      workflowState: sharedState,
      idempotencyStore: new InMemoryIdempotencyStore(),
      agentWorker: { executeStep: agentSpy },
    });
    const engineB = new ManagedWorkflowEngine({
      definitionRegistry: sharedRegistry,
      workflowState: sharedState,
      idempotencyStore: new InMemoryIdempotencyStore(),
      agentWorker: { executeStep: agentSpy },
    });

    const exec = await engineA.start(
      "tenant-a",
      "generic-approval-flow",
      { requestCode: "C3F1-AB" },
      "k-c3f1-ab",
      "c-c3f1-ab"
    );

    // 1. Test A (Same-engine concurrent invocation): second advanceStep rejects step_already_in_progress without calling worker!
    const firstAdvance = engineA.advanceStep("tenant-a", exec.id);
    await agentStarted;
    expect(agentSpy).toHaveBeenCalledTimes(1);

    await expect(engineA.advanceStep("tenant-a", exec.id)).rejects.toThrow("step_already_in_progress");
    expect(agentSpy).toHaveBeenCalledTimes(1);

    // 2. Test B (Cross-engine invocation): Engine B sharing same WorkflowStatePort ALSO rejects step_already_in_progress!
    await expect(engineB.advanceStep("tenant-a", exec.id)).rejects.toThrow("step_already_in_progress");
    expect(agentSpy).toHaveBeenCalledTimes(1);

    // First authoritative invocation completes cleanly.
    releaseAgent({ extractedCode: "ONCE" });
    const afterAgent = await firstAdvance;
    expect(afterAgent.currentStep).toBe("run_tool");
    expect(agentSpy).toHaveBeenCalledTimes(1);

    // Same guarantee holds for tool broker steps across competing engines.
    let releaseTool!: () => void;
    let toolStartedResolve!: () => void;
    const toolStarted = new Promise<void>((r) => { toolStartedResolve = r; });
    const brokerSpy = vi.fn<ToolExecutionBrokerPort["execute"]>(() => {
      toolStartedResolve();
      return new Promise((resolve) => {
        releaseTool = () => resolve({ status: "succeeded", mode: "mock", output: { outcome: "done" } });
      });
    });
    const toolEngineA = new ManagedWorkflowEngine({
      definitionRegistry: sharedRegistry,
      workflowState: sharedState,
      idempotencyStore: new InMemoryIdempotencyStore(),
      toolBroker: { execute: brokerSpy },
    });
    const toolEngineB = new ManagedWorkflowEngine({
      definitionRegistry: sharedRegistry,
      workflowState: sharedState,
      idempotencyStore: new InMemoryIdempotencyStore(),
      toolBroker: { execute: brokerSpy },
    });

    const firstTool = toolEngineA.advanceStep("tenant-a", exec.id);
    await toolStarted;
    await expect(toolEngineA.advanceStep("tenant-a", exec.id)).rejects.toThrow("step_already_in_progress");
    await expect(toolEngineB.advanceStep("tenant-a", exec.id)).rejects.toThrow("step_already_in_progress");
    expect(brokerSpy).toHaveBeenCalledTimes(1);

    releaseTool();
    const completed = await firstTool;
    expect(completed.status).toBe("completed");
  });

  it("Cycle 3 Finding 1 Test C & D: requires authorized retry transition after failure and prevents duplicate execution under synchronized CAS race", async () => {
    // 1. Test C (Legitimate retry only via recordStepFailure -> resumeRetry, never direct advanceStep bypass)
    const brokerKeys: string[] = [];
    let attempt = 0;
    const { engine, advanceClock } = setupEngine({
      toolBroker: {
        async execute(req) {
          attempt++;
          brokerKeys.push(req.idempotencyKey);
          if (attempt === 1) {
            return { status: "failed", mode: "mock", reasonCode: "transient_timeout" };
          }
          return { status: "succeeded", mode: "mock", output: { outcome: "retried_ok" } };
        },
      },
      definitionOverrides: {
        steps: [
          { id: "retry_tool", type: "tool", targetRef: "tool-r", idempotencyStrategy: "idempotency_key" },
          { id: "finish", type: "end" },
        ],
        transitions: [{ from: "retry_tool", to: "finish" }],
      },
    });
    const rExec = await engine.start("tenant-a", "generic-approval-flow", { requestCode: "C3F1-C" }, "k-c3f1-c", "c-c3f1-c");
    await expect(engine.advanceStep("tenant-a", rExec.id)).rejects.toThrow("transient_timeout");

    // Calling advanceStep again directly WITHOUT scheduling & resuming retry fails closed!
    await expect(engine.advanceStep("tenant-a", rExec.id)).rejects.toThrow("retry_not_eligible");
    expect(attempt).toBe(1);

    await engine.recordStepFailure("tenant-a", rExec.id, {
      code: "transient_timeout",
      message: "retryable",
      transient: true,
    });
    advanceClock(500);
    await engine.resumeRetry("tenant-a", rExec.id);
    const doneRetry = await engine.advanceStep("tenant-a", rExec.id);
    expect(doneRetry.status).toBe("completed");
    expect(attempt).toBe(2);
    expect(brokerKeys).toEqual([`${rExec.id}:retry_tool:1`, `${rExec.id}:retry_tool:1`]);

    // 2. Test D (Synchronized CAS race between two engines claiming same "entered" step -> only 1 invokes worker!)
    const baseState = new InMemoryWorkflowState();
    const sharedReg = new InMemoryWorkflowDefinitionRegistry();
    sharedReg.register(
      makeBaseDefinition({
        status: "approved",
        steps: [
          { id: "race_agent", type: "agent", targetRef: "agent-race" },
          { id: "finish", type: "end" },
        ],
        transitions: [{ from: "race_agent", to: "finish" }],
      })
    );
    const bootstrapEngine = new ManagedWorkflowEngine({
      definitionRegistry: sharedReg,
      workflowState: baseState,
      idempotencyStore: new InMemoryIdempotencyStore(),
    });
    const raceExec = await bootstrapEngine.start("tenant-a", "generic-approval-flow", { requestCode: "C3F1-D" }, "k-c3f1-d", "c-c3f1-d");

    let gateOpen!: () => void;
    const barrier = new Promise<void>((r) => { gateOpen = r; });
    let readCount = 0;
    const syncedState: WorkflowStatePort = {
      create: (e) => baseState.create(e),
      findByIdempotencyKey: (t, k) => baseState.findByIdempotencyKey(t, k),
      update: (t, id, p) => baseState.update(t, id, p),
      compareAndSwapUpdate: (t, id, v, n) => baseState.compareAndSwapUpdate(t, id, v, n),
      async get(t, id) {
        const res = await baseState.get(t, id);
        if (readCount < 2 && id === raceExec.id) {
          readCount++;
          if (readCount === 2) {
            gateOpen();
          }
          await barrier;
        }
        return res;
      },
    };
    const raceWorkerSpy = vi.fn<WorkflowAgentWorkerPort["executeStep"]>(async () => ({ outcome: "race_win" }));
    const e1 = new ManagedWorkflowEngine({
      definitionRegistry: sharedReg,
      workflowState: syncedState,
      idempotencyStore: new InMemoryIdempotencyStore(),
      agentWorker: { executeStep: raceWorkerSpy },
    });
    const e2 = new ManagedWorkflowEngine({
      definitionRegistry: sharedReg,
      workflowState: syncedState,
      idempotencyStore: new InMemoryIdempotencyStore(),
      agentWorker: { executeStep: raceWorkerSpy },
    });

    const [res1, res2] = await Promise.allSettled([
      e1.advanceStep("tenant-a", raceExec.id),
      e2.advanceStep("tenant-a", raceExec.id),
    ]);
    expect(raceWorkerSpy).toHaveBeenCalledTimes(1);
    expect([res1.status, res2.status].sort()).toEqual(["fulfilled", "rejected"]);
    const loser = (res1.status === "rejected" ? res1 : res2) as PromiseRejectedResult;
    expect(String(loser.reason)).toContain("version_conflict");
    const finalRace = await baseState.get("tenant-a", raceExec.id);
    expect(finalRace?.status).toBe("completed");
    expect(finalRace?.stepExecutions?.filter((s) => s.stepId === "race_agent")).toHaveLength(1);
  });

  it("Cycle 3 Finding 2 Tests A-F: coordinates cross-engine cancellation across shared WorkflowStatePort while isolating tenants, separate stores, and stale cleanup", async () => {
    const sharedState = new InMemoryWorkflowState();
    const otherState = new InMemoryWorkflowState();
    const registry = new InMemoryWorkflowDefinitionRegistry();
    registry.register(
      makeBaseDefinition({
        status: "approved",
        steps: [
          {
            id: "long_agent",
            type: "agent",
            idempotencyStrategy: "read_only",
            compensationHook: { reversible: true, compensationStepRef: "undo_long" },
          },
          { id: "finish", type: "end" },
        ],
        transitions: [{ from: "long_agent", to: "finish" }],
      })
    );

    const signals = new Map<string, AbortSignal>();
    const resolvers = new Map<string, { resolve: (v: Readonly<Record<string, unknown>>) => void; reject: (e: Error) => void }>();
    const startedSignals = new Map<string, () => void>();
    const waitStarted = (id: string) => new Promise<void>((r) => startedSignals.set(id, r));

    const worker: WorkflowAgentWorkerPort = {
      executeStep({ tenantId, executionId, abortSignal }) {
        const key = `${tenantId}:${executionId}`;
        if (abortSignal) {
          signals.set(key, abortSignal);
        }
        startedSignals.get(key)?.();
        return new Promise((resolve, reject) => {
          resolvers.set(key, { resolve, reject });
        });
      },
    };

    const engineA = new ManagedWorkflowEngine({
      definitionRegistry: registry,
      workflowState: sharedState,
      idempotencyStore: new InMemoryIdempotencyStore(),
      agentWorker: worker,
    });
    const engineB = new ManagedWorkflowEngine({
      definitionRegistry: registry,
      workflowState: sharedState,
      idempotencyStore: new InMemoryIdempotencyStore(),
    });
    const isolatedEngineC = new ManagedWorkflowEngine({
      definitionRegistry: registry,
      workflowState: otherState,
      idempotencyStore: new InMemoryIdempotencyStore(),
    });

    // 1. Test A + D + E: Tenant A & Tenant B start active executions on Engine A; isolated Engine C uses separate state.
    const execA = await engineA.start("tenant-a", "generic-approval-flow", { requestCode: "C3F2-A" }, "k-c3f2-a", "c-c3f2-a");
    const execB = await engineA.start("tenant-b", "generic-approval-flow", { requestCode: "C3F2-B" }, "k-c3f2-b", "c-c3f2-b");

    const pWaitA = waitStarted(`tenant-a:${execA.id}`);
    const pWaitB = waitStarted(`tenant-b:${execB.id}`);
    const runA = engineA.advanceStep("tenant-a", execA.id);
    const runB = engineA.advanceStep("tenant-b", execB.id);
    await Promise.all([pWaitA, pWaitB]);

    const sigA = signals.get(`tenant-a:${execA.id}`)!;
    const sigB = signals.get(`tenant-b:${execB.id}`)!;
    expect(sigA.aborted).toBe(false);
    expect(sigB.aborted).toBe(false);

    // Test D (Tenant isolation): wrong-tenant cancel on Engine B fails without aborting tenant-a.
    await expect(engineB.cancel("tenant-b", execA.id, "cross_tenant_cancel")).rejects.toThrow("execution_not_found");
    expect(sigA.aborted).toBe(false);

    // Test E (Registry isolation): Engine C on different WorkflowStatePort cannot see or abort execA.
    await expect(isolatedEngineC.cancel("tenant-a", execA.id, "wrong_store")).rejects.toThrow("execution_not_found");
    expect(sigA.aborted).toBe(false);

    // Test A (Cross-engine cancellation): Engine B cancels execA -> Engine A's AbortSignal aborts & shared state becomes cancelled!
    const cancelledA = await engineB.cancel("tenant-a", execA.id, "cross_engine_stop");
    expect(sigA.aborted).toBe(true);
    expect(sigB.aborted).toBe(false); // tenant-b untouched!
    expect(cancelledA.status).toBe("cancelled");
    expect(cancelledA.compensationPlan).toBeUndefined();

    // Test B (Late resolution after cross-engine cancel): worker resolves -> Phase 3 CAS preserves cancelled!
    resolvers.get(`tenant-a:${execA.id}`)!.resolve({ outcome: "late_success" });
    await expect(runA).rejects.toThrow("concurrent_state_change:cancelled");
    expect((await engineA.getExecution("tenant-a", execA.id))?.status).toBe("cancelled");

    // 2. Test C (Late rejection after cross-engine cancel): repeat with rejected promise!
    const execC = await engineA.start("tenant-a", "generic-approval-flow", { requestCode: "C3F2-C" }, "k-c3f2-c", "c-c3f2-c");
    const pWaitC = waitStarted(`tenant-a:${execC.id}`);
    const runC = engineA.advanceStep("tenant-a", execC.id);
    await pWaitC;
    await engineB.cancel("tenant-a", execC.id, "cancel_before_reject");
    expect(signals.get(`tenant-a:${execC.id}`)?.aborted).toBe(true);
    resolvers.get(`tenant-a:${execC.id}`)!.reject(new Error("late_failure"));
    await expect(runC).rejects.toThrow("concurrent_state_change:cancelled");
    expect((await engineB.getExecution("tenant-a", execC.id))?.status).toBe("cancelled");

    // Finish tenant-b cleanly so no dangling test state remains
    resolvers.get(`tenant-b:${execB.id}`)!.resolve({ outcome: "ok" });
    await runB;

    // 3. Test F (Stale cleanup across competing engines): attempt 1 settles late after attempt 2 started on Engine A; Engine B cancel still aborts attempt 2!
    let nowMs = 1_765_700_000_000;
    const retryState = new InMemoryWorkflowState(() => new Date(nowMs).toISOString());
    const retryA = new ManagedWorkflowEngine({
      definitionRegistry: registry,
      workflowState: retryState,
      idempotencyStore: new InMemoryIdempotencyStore(),
      agentWorker: worker,
      nowMsProvider: () => nowMs,
    });
    const retryB = new ManagedWorkflowEngine({
      definitionRegistry: registry,
      workflowState: retryState,
      idempotencyStore: new InMemoryIdempotencyStore(),
      nowMsProvider: () => nowMs,
    });

    const fExec = await retryA.start("tenant-a", "generic-approval-flow", { requestCode: "C3F2-F" }, "k-c3f2-f", "c-c3f2-f");
    const pW1 = waitStarted(`tenant-a:${fExec.id}`);
    const attempt1Promise = retryA.advanceStep("tenant-a", fExec.id);
    attempt1Promise.catch(() => undefined);
    await pW1;
    const attempt1Resolver = resolvers.get(`tenant-a:${fExec.id}`)!;

    await retryA.recordStepFailure("tenant-a", fExec.id, {
      code: "transient_timeout",
      message: "retry attempt",
      transient: true,
    });
    nowMs += 500;
    await retryA.resumeRetry("tenant-a", fExec.id);

    const pW2 = waitStarted(`tenant-a:${fExec.id}`);
    const attempt2Promise = retryA.advanceStep("tenant-a", fExec.id);
    attempt2Promise.catch(() => undefined);
    await pW2;
    const sigAttempt2 = signals.get(`tenant-a:${fExec.id}`)!;
    expect(sigAttempt2.aborted).toBe(false);

    // Attempt 1 settles late -> its finally must NOT remove Attempt 2's controller from shared registry!
    attempt1Resolver.resolve({ outcome: "stale" });
    await expect(attempt1Promise).rejects.toThrow("concurrent_state_change");
    expect(sigAttempt2.aborted).toBe(false);

    // Engine B cancels -> MUST still locate and abort Attempt 2's active controller!
    await retryB.cancel("tenant-a", fExec.id, "abort_attempt_2");
    expect(sigAttempt2.aborted).toBe(true);
  });

  it("Cycle 3 Finding 3 Tests A-E: cleans up controllers/timers and transitions failure safely when agent worker or tool broker throws synchronously or rejects", async () => {
    const baseState = new InMemoryWorkflowState();
    const registry = new InMemoryWorkflowDefinitionRegistry();
    registry.register(
      makeBaseDefinition({
        status: "approved",
        steps: [
          {
            id: "sync_agent",
            type: "agent",
            compensationHook: { reversible: true, compensationStepRef: "undo_agent" },
          },
          { id: "finish", type: "end" },
        ],
        transitions: [{ from: "sync_agent", to: "finish" }],
      })
    );

    // 1. Test A: Synchronous agent exception inside executeStep -> fails cleanly, redacts secrets, clears timers/controllers, never leaves state "running".
    const syncAgentEngine = new ManagedWorkflowEngine({
      definitionRegistry: registry,
      workflowState: baseState,
      idempotencyStore: new InMemoryIdempotencyStore(),
      agentWorker: {
        executeStep() {
          throw new Error("boom Bearer super-secret-jwt\nstack line");
        },
      },
    });
    const exSyncA = await syncAgentEngine.start("tenant-a", "generic-approval-flow", { requestCode: "C3F3-A" }, "k-c3f3-a", "c-c3f3-a");
    await expect(syncAgentEngine.advanceStep("tenant-a", exSyncA.id)).rejects.toThrow("boom Bearer [REDACTED]");
    const stSyncA = await baseState.get("tenant-a", exSyncA.id);
    expect(stSyncA?.status).toBe("failed");
    expect(stSyncA?.sanitizedFailure?.message).toBe("boom Bearer [REDACTED]");
    expect(stSyncA?.stepExecutions?.[0]?.state).toBe("failed");
    expect(stSyncA?.stepExecutions?.[0]?.sideEffectStatus).toBe("failed");
    expect(stSyncA?.compensationPlan).toBeUndefined();

    // 2. Test B: Asynchronous agent rejection -> identical failure state & redaction.
    const asyncAgentEngine = new ManagedWorkflowEngine({
      definitionRegistry: registry,
      workflowState: baseState,
      idempotencyStore: new InMemoryIdempotencyStore(),
      agentWorker: {
        async executeStep() {
          throw new Error("async_fail token=secret999");
        },
      },
    });
    const exAsyncA = await asyncAgentEngine.start("tenant-a", "generic-approval-flow", { requestCode: "C3F3-B" }, "k-c3f3-b", "c-c3f3-b");
    await expect(asyncAgentEngine.advanceStep("tenant-a", exAsyncA.id)).rejects.toThrow("async_fail token=[REDACTED]");
    const stAsyncA = await baseState.get("tenant-a", exAsyncA.id);
    expect(stAsyncA?.status).toBe("failed");
    expect(stAsyncA?.sanitizedFailure?.message).toBe("async_fail token=[REDACTED]");

    // 3. Test C & D: Synchronous broker throw and asynchronous broker rejection -> fail cleanly & clean up.
    const toolReg = new InMemoryWorkflowDefinitionRegistry();
    toolReg.register(
      makeBaseDefinition({
        status: "approved",
        steps: [
          {
            id: "sync_tool",
            type: "tool",
            targetRef: "tool-boom",
            idempotencyStrategy: "idempotency_key",
            compensationHook: { reversible: true, compensationStepRef: "undo_tool" },
          },
          { id: "finish", type: "end" },
        ],
        transitions: [{ from: "sync_tool", to: "finish" }],
      })
    );
    const syncBrokerEngine = new ManagedWorkflowEngine({
      definitionRegistry: toolReg,
      workflowState: baseState,
      idempotencyStore: new InMemoryIdempotencyStore(),
      toolBroker: {
        execute() {
          throw new Error("broker_sync_boom secret=abc");
        },
      },
    });
    const exSyncT = await syncBrokerEngine.start("tenant-a", "generic-approval-flow", { requestCode: "C3F3-C" }, "k-c3f3-c", "c-c3f3-c");
    await expect(syncBrokerEngine.advanceStep("tenant-a", exSyncT.id)).rejects.toThrow("broker_sync_boom secret=[REDACTED]");
    const stSyncT = await baseState.get("tenant-a", exSyncT.id);
    expect(stSyncT?.status).toBe("failed");
    expect(stSyncT?.stepExecutions?.[0]?.sideEffectStatus).toBe("failed");

    const asyncBrokerEngine = new ManagedWorkflowEngine({
      definitionRegistry: toolReg,
      workflowState: baseState,
      idempotencyStore: new InMemoryIdempotencyStore(),
      toolBroker: {
        async execute() {
          throw new Error("broker_async_boom api_key=xyz");
        },
      },
    });
    const exAsyncT = await asyncBrokerEngine.start("tenant-a", "generic-approval-flow", { requestCode: "C3F3-D" }, "k-c3f3-d", "c-c3f3-d");
    await expect(asyncBrokerEngine.advanceStep("tenant-a", exAsyncT.id)).rejects.toThrow("broker_async_boom api_key=[REDACTED]");
    expect((await baseState.get("tenant-a", exAsyncT.id))?.status).toBe("failed");

    // 4. Test E: Synchronous exception racing against cancellation -> CAS preserves terminal "cancelled" state!
    let cancelPromise!: Promise<unknown>;
    const cancelPeer = new ManagedWorkflowEngine({
      definitionRegistry: registry,
      workflowState: baseState,
      idempotencyStore: new InMemoryIdempotencyStore(),
    });
    const raceSyncEngine = new ManagedWorkflowEngine({
      definitionRegistry: registry,
      workflowState: baseState,
      idempotencyStore: new InMemoryIdempotencyStore(),
      agentWorker: {
        executeStep({ executionId }) {
          cancelPromise = cancelPeer.cancel("tenant-a", executionId, "cancel_during_sync_throw");
          throw new Error("sync_after_cancel_queued");
        },
      },
    });
    const exRace = await raceSyncEngine.start("tenant-a", "generic-approval-flow", { requestCode: "C3F3-E" }, "k-c3f3-e", "c-c3f3-e");
    await expect(raceSyncEngine.advanceStep("tenant-a", exRace.id)).rejects.toThrow(
      /concurrent_state_change:cancelled|version_conflict/
    );
    await cancelPromise;
    expect((await baseState.get("tenant-a", exRace.id))?.status).toBe("cancelled");
  });
});


describe("M1-07 Claim-to-Registration Race & Synchronous Cleanup Verification Suites", () => {
  it("Test A & B: prevents worker or broker dispatch when competing engine cancels or expires execution during paused claim CAS resolution", async () => {
    for (const stepKind of ["agent", "tool"] as const) {
      let nowMs = 1_765_800_000_000;
      const backingState = new InMemoryWorkflowState(() => new Date(nowMs).toISOString());
      const registry = new InMemoryWorkflowDefinitionRegistry();
      registry.register(
        makeBaseDefinition({
          status: "approved",
          steps: [
            stepKind === "agent"
              ? { id: "claimed_step", type: "agent", targetRef: "agent-claim", timeoutMs: 5_000 }
              : { id: "claimed_step", type: "tool", targetRef: "tool-claim", idempotencyStrategy: "idempotency_key", timeoutMs: 5_000 },
            { id: "finish", type: "end" },
          ],
          transitions: [{ from: "claimed_step", to: "finish" }],
        })
      );

      for (const raceOutcome of ["cancelled", "expired"] as const) {
        let pauseNextClaimCas = true;
        let casCommittedResolve!: () => void;
        const casCommitted = new Promise<void>((r) => { casCommittedResolve = r; });
        let casReleaseResolve!: () => void;
        const casRelease = new Promise<void>((r) => { casReleaseResolve = r; });

        const controlledState: WorkflowStatePort = {
          create: (ex) => backingState.create(ex),
          get: (t, id) => backingState.get(t, id),
          update: (t, id, patch) => backingState.update(t, id, patch),
          findByIdempotencyKey: (t, k) => backingState.findByIdempotencyKey(t, k),
          async compareAndSwapUpdate(tenantId, executionId, expectedVersion, nextState) {
            const committed = await backingState.compareAndSwapUpdate(
              tenantId,
              executionId,
              expectedVersion,
              nextState
            );
            if (
              pauseNextClaimCas &&
              nextState.status === "running" &&
              nextState.stepExecutions?.some((s) => s.stepId === "claimed_step" && s.state === "started")
            ) {
              pauseNextClaimCas = false;
              casCommittedResolve();
              await casRelease;
            }
            return committed;
          },
        };

        const agentSpy = vi.fn<WorkflowAgentWorkerPort["executeStep"]>(async () => ({ outcome: "should_not_run" }));
        const brokerSpy = vi.fn<ToolExecutionBrokerPort["execute"]>(async () => ({
          status: "succeeded",
          mode: "mock",
          output: { outcome: "should_not_run" },
        }));

        const engineA = new ManagedWorkflowEngine({
          definitionRegistry: registry,
          workflowState: controlledState,
          idempotencyStore: new InMemoryIdempotencyStore(),
          agentWorker: stepKind === "agent" ? { executeStep: agentSpy } : undefined,
          toolBroker: stepKind === "tool" ? { execute: brokerSpy } : undefined,
          nowMsProvider: () => nowMs,
        });
        const engineB = new ManagedWorkflowEngine({
          definitionRegistry: registry,
          workflowState: controlledState,
          idempotencyStore: new InMemoryIdempotencyStore(),
          nowMsProvider: () => nowMs,
        });

        const exec = await engineA.start(
          "tenant-a",
          "generic-approval-flow",
          { requestCode: `RACE-${stepKind}-${raceOutcome}` },
          `k-claim-${stepKind}-${raceOutcome}`,
          `c-claim-${stepKind}-${raceOutcome}`
        );

        const advancePromise = engineA.advanceStep("tenant-a", exec.id);
        await casCommitted;

        if (raceOutcome === "cancelled") {
          const cancelled = await engineB.cancel("tenant-a", exec.id, "cancel_during_claim_cas");
          expect(cancelled.status).toBe("cancelled");
        } else {
          nowMs += 6_000;
          const expired = await engineB.enforceTimeout("tenant-a", exec.id);
          expect(expired.status).toBe("expired");
        }

        casReleaseResolve();
        if (raceOutcome === "cancelled") {
          await expect(advancePromise).rejects.toThrow("concurrent_state_change:cancelled");
        } else {
          await expect(advancePromise).rejects.toThrow("execution_expired_during_step");
        }

        expect(agentSpy).not.toHaveBeenCalled();
        expect(brokerSpy).not.toHaveBeenCalled();
        const stored = await backingState.get("tenant-a", exec.id);
        expect(stored?.status).toBe(raceOutcome);
      }
    }
  });

  it("Test C & D: keeps cross-engine abort intact after registration and cleans up losing CAS claims without disturbing winning controller", async () => {
    const baseState = new InMemoryWorkflowState();
    const registry = new InMemoryWorkflowDefinitionRegistry();
    registry.register(
      makeBaseDefinition({
        status: "approved",
        steps: [
          { id: "race_agent", type: "agent", targetRef: "agent-cd" },
          { id: "finish", type: "end" },
        ],
        transitions: [{ from: "race_agent", to: "finish" }],
      })
    );

    const starter = new ManagedWorkflowEngine({
      definitionRegistry: registry,
      workflowState: baseState,
      idempotencyStore: new InMemoryIdempotencyStore(),
    });
    const exec = await starter.start("tenant-a", "generic-approval-flow", { requestCode: "CD-1" }, "k-cd-1", "c-cd-1");

    // Synchronize Engine A and Engine B on pre-claim get() so both attempt CAS from version V,
    // holding the winning Engine A worker open on a deferred promise!
    let barrierOpen!: () => void;
    const getBarrier = new Promise<void>((r) => { barrierOpen = r; });
    let preClaimReads = 0;
    const raceState: WorkflowStatePort = {
      create: (ex) => baseState.create(ex),
      findByIdempotencyKey: (t, k) => baseState.findByIdempotencyKey(t, k),
      update: (t, id, p) => baseState.update(t, id, p),
      compareAndSwapUpdate: (t, id, ev, ns) => baseState.compareAndSwapUpdate(t, id, ev, ns),
      async get(t, id) {
        const res = await baseState.get(t, id);
        if (preClaimReads < 2 && id === exec.id) {
          preClaimReads++;
          if (preClaimReads === 2) {
            barrierOpen();
          }
          await getBarrier;
        }
        return res;
      },
    };

    let winnerStartedResolve!: () => void;
    const winnerStarted = new Promise<void>((r) => { winnerStartedResolve = r; });
    let winnerSignal: AbortSignal | undefined;
    const winnerSpy = vi.fn<WorkflowAgentWorkerPort["executeStep"]>(({ abortSignal }) => {
      winnerSignal = abortSignal;
      winnerStartedResolve();
      return new Promise((resolve) => {
        abortSignal?.addEventListener("abort", () => {
          resolve({ outcome: "aborted" });
        });
      });
    });
    const loserSpy = vi.fn<WorkflowAgentWorkerPort["executeStep"]>(async () => ({ outcome: "loser_should_not_run" }));

    const engineA = new ManagedWorkflowEngine({
      definitionRegistry: registry,
      workflowState: raceState,
      idempotencyStore: new InMemoryIdempotencyStore(),
      agentWorker: { executeStep: winnerSpy },
    });
    const engineB = new ManagedWorkflowEngine({
      definitionRegistry: registry,
      workflowState: raceState,
      idempotencyStore: new InMemoryIdempotencyStore(),
      agentWorker: { executeStep: loserSpy },
    });

    const pA = engineA.advanceStep("tenant-a", exec.id);
    const pB = engineB.advanceStep("tenant-a", exec.id);
    pA.catch(() => undefined);

    // Engine B must lose CAS claim without invoking loserSpy and without removing Engine A's winning controller!
    await expect(pB).rejects.toThrow("version_conflict");
    expect(loserSpy).not.toHaveBeenCalled();

    await winnerStarted;
    expect(winnerSpy).toHaveBeenCalledTimes(1);
    expect(winnerSignal?.aborted).toBe(false);

    // Test C: Engine B cancelling through shared state MUST still abort Engine A's registered worker!
    const cancelled = await engineB.cancel("tenant-a", exec.id, "abort_winner_after_loser_cas_fail");
    expect(cancelled.status).toBe("cancelled");
    expect(winnerSignal?.aborted).toBe(true);
    await expect(pA).rejects.toThrow("concurrent_state_change:cancelled");
  });

  it("Test E & Sync Cleanup Verification: preserves retry token cleanup and explicitly verifies zero timer/controller leaks on sync exceptions", async () => {
    const baseState = new InMemoryWorkflowState();
    const registry = new InMemoryWorkflowDefinitionRegistry();
    registry.register(
      makeBaseDefinition({
        status: "approved",
        steps: [
          {
            id: "sync_agent",
            type: "agent",
            compensationHook: { reversible: true, compensationStepRef: "undo_agent" },
          },
          { id: "finish", type: "end" },
        ],
        transitions: [{ from: "sync_agent", to: "finish" }],
      })
    );

    const setTimeoutSpy = vi.spyOn(globalThis, "setTimeout");
    const clearTimeoutSpy = vi.spyOn(globalThis, "clearTimeout");

    try {
      // 1. Synchronous agent exception: verify setTimeout handle cleared and controller removed from shared registry.
      let capturedAgentSignal: AbortSignal | undefined;
      const syncAgentEngine = new ManagedWorkflowEngine({
        definitionRegistry: registry,
        workflowState: baseState,
        idempotencyStore: new InMemoryIdempotencyStore(),
        agentWorker: {
          executeStep({ abortSignal }) {
            capturedAgentSignal = abortSignal;
            throw new Error("sync_fail Bearer top-secret-token");
          },
        },
      });
      const peerCanceller = new ManagedWorkflowEngine({
        definitionRegistry: registry,
        workflowState: baseState,
        idempotencyStore: new InMemoryIdempotencyStore(),
      });

      const exA = await syncAgentEngine.start("tenant-a", "generic-approval-flow", { requestCode: "SYNC-A" }, "k-sync-a", "c-sync-a");
      const setCountBeforeA = setTimeoutSpy.mock.calls.length;
      await expect(syncAgentEngine.advanceStep("tenant-a", exA.id)).rejects.toThrow("sync_fail Bearer [REDACTED]");
      const createdTimersA = setTimeoutSpy.mock.results
        .slice(setCountBeforeA)
        .map((r) => r.value);
      expect(createdTimersA.length).toBeGreaterThan(0);
      for (const timerHandle of createdTimersA) {
        expect(clearTimeoutSpy).toHaveBeenCalledWith(timerHandle);
      }

      // Prove controller was removed from shared registry: even if status were reset to running in test store
      // and peerCanceller cancelled that executionId, capturedAgentSignal MUST NOT receive an abort!
      expect(capturedAgentSignal?.aborted).toBe(false);
      const rowA = await baseState.get("tenant-a", exA.id);
      expect(rowA?.status).toBe("failed");
      await baseState.compareAndSwapUpdate("tenant-a", exA.id, rowA!.version, {
        ...(rowA as never),
        status: "running",
      });
      await peerCanceller.cancel("tenant-a", exA.id, "probe_leaked_agent_controller");
      expect(capturedAgentSignal?.aborted).toBe(false);

      // 2. Synchronous broker exception: verify timer cleared AND zero leaked controller in shared registry.
      const toolReg = new InMemoryWorkflowDefinitionRegistry();
      toolReg.register(
        makeBaseDefinition({
          status: "approved",
          steps: [
            { id: "sync_tool", type: "tool", targetRef: "tool-sync", idempotencyStrategy: "idempotency_key" },
            { id: "finish", type: "end" },
          ],
          transitions: [{ from: "sync_tool", to: "finish" }],
        })
      );
      const syncBrokerEngine = new ManagedWorkflowEngine({
        definitionRegistry: toolReg,
        workflowState: baseState,
        idempotencyStore: new InMemoryIdempotencyStore(),
        toolBroker: {
          execute() {
            throw new Error("broker_sync_fail secret=123");
          },
        },
      });
      const toolPeerCanceller = new ManagedWorkflowEngine({
        definitionRegistry: toolReg,
        workflowState: baseState,
        idempotencyStore: new InMemoryIdempotencyStore(),
      });

      const exT = await syncBrokerEngine.start("tenant-a", "generic-approval-flow", { requestCode: "SYNC-T" }, "k-sync-t", "c-sync-t");
      const setCountBeforeT = setTimeoutSpy.mock.calls.length;
      await expect(syncBrokerEngine.advanceStep("tenant-a", exT.id)).rejects.toThrow("broker_sync_fail secret=[REDACTED]");
      const createdTimersT = setTimeoutSpy.mock.results
        .slice(setCountBeforeT)
        .map((r) => r.value);
      expect(createdTimersT.length).toBeGreaterThan(0);
      for (const timerHandle of createdTimersT) {
        expect(clearTimeoutSpy).toHaveBeenCalledWith(timerHandle);
      }

      const rowT = await baseState.get("tenant-a", exT.id);
      expect(rowT?.status).toBe("failed");
      await baseState.compareAndSwapUpdate("tenant-a", exT.id, rowT!.version, {
        ...(rowT as never),
        status: "running",
      });
      const abortSpy = vi.spyOn(AbortController.prototype, "abort");
      try {
        await toolPeerCanceller.cancel("tenant-a", exT.id, "probe_leaked_tool_controller");
        expect(abortSpy).not.toHaveBeenCalled();
      } finally {
        abortSpy.mockRestore();
      }
    } finally {
      setTimeoutSpy.mockRestore();
      clearTimeoutSpy.mockRestore();
    }
  });
});

describe("M1-07 Corrective Cycle 5: Post-CAS Remaining Deadline Recalculation", () => {
  it("Test A: recalculates post-CAS remaining budget (2s instead of 5s after 3s CAS latency) and keeps original absolute deadline", async () => {
    for (const stepKind of ["agent", "tool"] as const) {
      let nowMs = Date.UTC(2026, 0, 1, 0, 0, 0);
      const backingState = new InMemoryWorkflowState(() => new Date(nowMs).toISOString());
      const registry = new InMemoryWorkflowDefinitionRegistry();
      registry.register(
        makeBaseDefinition({
          status: "approved",
          defaultTimeoutMs: 60_000,
          steps: [
            stepKind === "agent"
              ? { id: "bounded_step", type: "agent", targetRef: "agent-c5", timeoutMs: 5_000 }
              : {
                  id: "bounded_step",
                  type: "tool",
                  targetRef: "tool-c5",
                  idempotencyStrategy: "idempotency_key",
                  timeoutMs: 5_000,
                },
            { id: "finish", type: "end" },
          ],
          transitions: [{ from: "bounded_step", to: "finish" }],
        })
      );

      // Part 1: Verify recalculated timer duration (~2000ms, never 5000ms) on normal completion
      {
        let pauseNextClaimCas = true;
        let casCommittedResolve!: () => void;
        const casCommitted = new Promise<void>((r) => {
          casCommittedResolve = r;
        });
        let casReleaseResolve!: () => void;
        const casRelease = new Promise<void>((r) => {
          casReleaseResolve = r;
        });

        const controlledState: WorkflowStatePort = {
          create: (ex) => backingState.create(ex),
          get: (t, id) => backingState.get(t, id),
          update: (t, id, patch) => backingState.update(t, id, patch),
          findByIdempotencyKey: (t, k) => backingState.findByIdempotencyKey(t, k),
          async compareAndSwapUpdate(tenantId, executionId, expectedVersion, nextState) {
            const committed = await backingState.compareAndSwapUpdate(
              tenantId,
              executionId,
              expectedVersion,
              nextState
            );
            if (
              pauseNextClaimCas &&
              nextState.status === "running" &&
              nextState.stepExecutions?.some((s) => s.stepId === "bounded_step" && s.state === "started")
            ) {
              pauseNextClaimCas = false;
              casCommittedResolve();
              await casRelease;
            }
            return committed;
          },
        };

        const capturedTimerDelays: number[] = [];
        let callsBeforeAdvance = 0;
        let workerCalls = 0;
        const setTimeoutSpy = vi.spyOn(globalThis, "setTimeout");
        const clearTimeoutSpy = vi.spyOn(globalThis, "clearTimeout");

        try {
          const engine = new ManagedWorkflowEngine({
            definitionRegistry: registry,
            workflowState: controlledState,
            idempotencyStore: new InMemoryIdempotencyStore(),
            nowMsProvider: () => nowMs,
            ...(stepKind === "agent"
              ? {
                  agentWorker: {
                    async executeStep() {
                      workerCalls += 1;
                      for (const call of setTimeoutSpy.mock.calls.slice(callsBeforeAdvance)) {
                        capturedTimerDelays.push(Number(call[1]));
                      }
                      return { outcome: "completed_within_recalculated_budget" };
                    },
                  },
                }
              : {
                  toolBroker: {
                    async execute() {
                      workerCalls += 1;
                      for (const call of setTimeoutSpy.mock.calls.slice(callsBeforeAdvance)) {
                        capturedTimerDelays.push(Number(call[1]));
                      }
                      return {
                        status: "succeeded",
                        mode: "live",
                        output: { outcome: "completed_tool_within_recalculated_budget" },
                      };
                    },
                  },
                }),
          });

          const started = await engine.start(
            "tenant-a",
            "generic-approval-flow",
            { requestCode: `C5-A1-${stepKind}` },
            `k-c5-a1-${stepKind}`,
            `c-c5-a1-${stepKind}`
          );
          const originalStepDeadlineAt = started.stepDeadlineAt;
          expect(originalStepDeadlineAt).toBe(new Date(nowMs + 5_000).toISOString());

          callsBeforeAdvance = setTimeoutSpy.mock.calls.length;
          const advancePromise = engine.advanceStep("tenant-a", started.id);
          await casCommitted;

          // Consume 3,000ms of the 5,000ms budget while CAS is paused (deadline remains nowMs + 5,000).
          nowMs += 3_000;
          casReleaseResolve();

          const finished = await advancePromise;
          expect(finished.status).toBe("completed");
          expect(workerCalls).toBe(1);
          expect(capturedTimerDelays.length).toBeGreaterThan(0);
          expect(capturedTimerDelays[capturedTimerDelays.length - 1]).toBe(2_000);
          expect(capturedTimerDelays).not.toContain(5_000);

          const createdHandles = setTimeoutSpy.mock.results
            .slice(callsBeforeAdvance)
            .map((r) => r.value);
          for (const handle of createdHandles) {
            expect(clearTimeoutSpy).toHaveBeenCalledWith(handle);
          }
        } finally {
          setTimeoutSpy.mockRestore();
          clearTimeoutSpy.mockRestore();
        }
      }

      // Part 2: Prove Phase 2 timer actually expires at 2,000ms (original 5,000ms deadline), not 1,999ms or +5,000ms.
      {
        vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
        const setTimeoutSpy = vi.spyOn(globalThis, "setTimeout");
        try {
          let pauseNextClaimCas = true;
          let casCommittedResolve!: () => void;
          const casCommitted = new Promise<void>((r) => {
            casCommittedResolve = r;
          });
          let casReleaseResolve!: () => void;
          const casRelease = new Promise<void>((r) => {
            casReleaseResolve = r;
          });
          let workerEnteredResolve!: () => void;
          const workerEntered = new Promise<void>((r) => {
            workerEnteredResolve = r;
          });
          let workerSignal: AbortSignal | undefined;

          const controlledState: WorkflowStatePort = {
            create: (ex) => backingState.create(ex),
            get: (t, id) => backingState.get(t, id),
            update: (t, id, patch) => backingState.update(t, id, patch),
            findByIdempotencyKey: (t, k) => backingState.findByIdempotencyKey(t, k),
            async compareAndSwapUpdate(tenantId, executionId, expectedVersion, nextState) {
              const committed = await backingState.compareAndSwapUpdate(
                tenantId,
                executionId,
                expectedVersion,
                nextState
              );
              if (
                pauseNextClaimCas &&
                nextState.status === "running" &&
                nextState.stepExecutions?.some((s) => s.stepId === "bounded_step" && s.state === "started")
              ) {
                pauseNextClaimCas = false;
                casCommittedResolve();
                await casRelease;
              }
              return committed;
            },
          };

          const engine = new ManagedWorkflowEngine({
            definitionRegistry: registry,
            workflowState: controlledState,
            idempotencyStore: new InMemoryIdempotencyStore(),
            nowMsProvider: () => nowMs,
            ...(stepKind === "agent"
              ? {
                  agentWorker: {
                    executeStep(req) {
                      workerSignal = req.abortSignal;
                      workerEnteredResolve();
                      return new Promise<never>(() => {
                        // Stays pending until Phase 2 timer aborts & expires.
                      });
                    },
                  },
                }
              : {
                  toolBroker: {
                    execute() {
                      workerEnteredResolve();
                      return new Promise<never>(() => {
                        // Stays pending until Phase 2 timer expires.
                      });
                    },
                  },
                }),
          });

          const started = await engine.start(
            "tenant-a",
            "generic-approval-flow",
            { requestCode: `C5-A2-${stepKind}` },
            `k-c5-a2-${stepKind}`,
            `c-c5-a2-${stepKind}`
          );
          const callsBeforeAdvance = setTimeoutSpy.mock.calls.length;
          const advancePromise = engine.advanceStep("tenant-a", started.id);
          // Attach noop rejection handler before driving timer so Vitest never reports unhandled rejection.
          advancePromise.catch(() => undefined);

          await casCommitted;
          nowMs += 3_000;
          casReleaseResolve();
          await workerEntered;

          const scheduledDelays = setTimeoutSpy.mock.calls
            .slice(callsBeforeAdvance)
            .map((c) => Number(c[1]));
          expect(scheduledDelays).toContain(2_000);
          expect(scheduledDelays).not.toContain(5_000);

          // At t = +4,999ms (1,999ms after CAS release), timer must NOT have fired yet.
          nowMs += 1_999;
          await vi.advanceTimersByTimeAsync(1_999);
          if (stepKind === "agent") {
            expect(workerSignal?.aborted).toBe(false);
          }

          // At t = +5,000ms (2,000ms after CAS release), recalculated timer fires and expires execution.
          nowMs += 1;
          await vi.advanceTimersByTimeAsync(1);
          await expect(advancePromise).rejects.toThrow("step_timeout_expired");
          if (stepKind === "agent") {
            expect(workerSignal?.aborted).toBe(true);
          }
          const finalState = await backingState.get("tenant-a", started.id);
          expect(finalState?.status).toBe("expired");
        } finally {
          setTimeoutSpy.mockRestore();
          vi.useRealTimers();
        }
      }
    }
  });

  it("Test B: expires execution fail-closed without invoking worker or broker when CAS consumes entire deadline (zero or negative)", async () => {
    for (const [idx, overageMs] of [0, 1_500].entries()) {
      for (const stepKind of ["agent", "tool"] as const) {
        let nowMs = Date.UTC(2026, 0, 1, 1, 0, 0);
        const backingState = new InMemoryWorkflowState(() => new Date(nowMs).toISOString());
        const registry = new InMemoryWorkflowDefinitionRegistry();
        registry.register(
          makeBaseDefinition({
            status: "approved",
            defaultTimeoutMs: 60_000,
            steps: [
              stepKind === "agent"
                ? { id: "expired_in_cas", type: "agent", targetRef: "agent-c5-exp", timeoutMs: 5_000 }
                : {
                    id: "expired_in_cas",
                    type: "tool",
                    targetRef: "tool-c5-exp",
                    idempotencyStrategy: "idempotency_key",
                    timeoutMs: 5_000,
                  },
              { id: "finish", type: "end" },
            ],
            transitions: [{ from: "expired_in_cas", to: "finish" }],
          })
        );

        let pauseNextClaimCas = true;
        let casCommittedResolve!: () => void;
        const casCommitted = new Promise<void>((r) => {
          casCommittedResolve = r;
        });
        let casReleaseResolve!: () => void;
        const casRelease = new Promise<void>((r) => {
          casReleaseResolve = r;
        });

        const controlledState: WorkflowStatePort = {
          create: (ex) => backingState.create(ex),
          get: (t, id) => backingState.get(t, id),
          update: (t, id, patch) => backingState.update(t, id, patch),
          findByIdempotencyKey: (t, k) => backingState.findByIdempotencyKey(t, k),
          async compareAndSwapUpdate(tenantId, executionId, expectedVersion, nextState) {
            const committed = await backingState.compareAndSwapUpdate(
              tenantId,
              executionId,
              expectedVersion,
              nextState
            );
            if (
              pauseNextClaimCas &&
              nextState.status === "running" &&
              nextState.stepExecutions?.some((s) => s.stepId === "expired_in_cas" && s.state === "started")
            ) {
              pauseNextClaimCas = false;
              casCommittedResolve();
              await casRelease;
            }
            return committed;
          },
        };

        const dispatchSpy = vi.fn(async () => ({ ok: true }));
        const engine = new ManagedWorkflowEngine({
          definitionRegistry: registry,
          workflowState: controlledState,
          idempotencyStore: new InMemoryIdempotencyStore(),
          nowMsProvider: () => nowMs,
          ...(stepKind === "agent"
            ? { agentWorker: { executeStep: dispatchSpy } }
            : { toolBroker: { execute: dispatchSpy } }),
        });

        const started = await engine.start(
          "tenant-a",
          "generic-approval-flow",
          { requestCode: `C5-B-${idx}-${stepKind}` },
          `k-c5-b-${idx}-${stepKind}`,
          `c-c5-b-${idx}-${stepKind}`
        );

        const advancePromise = engine.advanceStep("tenant-a", started.id);
        await casCommitted;

        // Advance clock to exact deadline (remainingMs = 0) or past deadline (remainingMs = -1500).
        nowMs += 5_000 + overageMs;
        casReleaseResolve();

        await expect(advancePromise).rejects.toThrow("step_timeout_expired");
        expect(dispatchSpy).not.toHaveBeenCalled();

        const finalState = await backingState.get("tenant-a", started.id);
        expect(finalState?.status).toBe("expired");
        expect(finalState?.stepDeadlineAt).toBeUndefined();
        expect(finalState?.stepExecutions?.[0]?.state).toBe("timed_out");
        if (stepKind === "tool") {
          expect(finalState?.stepExecutions?.[0]?.sideEffectStatus).toBe("failed");
        }

        // Terminal-state protection: subsequent cancel must fail closed without mutating "expired".
        await expect(engine.cancel("tenant-a", started.id, "after_expiry")).rejects.toThrow(
          "cannot_cancel_terminal_expired"
        );
        const afterCancelAttempt = await backingState.get("tenant-a", started.id);
        expect(afterCancelAttempt?.status).toBe("expired");
      }
    }
  });

  it("Test C: preserves Cycle 4 cancellation-during-CAS protection when partial time remains", async () => {
    let nowMs = Date.UTC(2026, 0, 1, 2, 0, 0);
    const backingState = new InMemoryWorkflowState(() => new Date(nowMs).toISOString());
    const registry = new InMemoryWorkflowDefinitionRegistry();
    registry.register(
      makeBaseDefinition({
        status: "approved",
        defaultTimeoutMs: 60_000,
        steps: [
          { id: "cancel_in_cas", type: "agent", targetRef: "agent-c5-cancel", timeoutMs: 5_000 },
          { id: "finish", type: "end" },
        ],
        transitions: [{ from: "cancel_in_cas", to: "finish" }],
      })
    );

    let pauseNextClaimCas = true;
    let casCommittedResolve!: () => void;
    const casCommitted = new Promise<void>((r) => {
      casCommittedResolve = r;
    });
    let casReleaseResolve!: () => void;
    const casRelease = new Promise<void>((r) => {
      casReleaseResolve = r;
    });

    const controlledState: WorkflowStatePort = {
      create: (ex) => backingState.create(ex),
      get: (t, id) => backingState.get(t, id),
      update: (t, id, patch) => backingState.update(t, id, patch),
      findByIdempotencyKey: (t, k) => backingState.findByIdempotencyKey(t, k),
      async compareAndSwapUpdate(tenantId, executionId, expectedVersion, nextState) {
        const committed = await backingState.compareAndSwapUpdate(
          tenantId,
          executionId,
          expectedVersion,
          nextState
        );
        if (
          pauseNextClaimCas &&
          nextState.status === "running" &&
          nextState.stepExecutions?.some((s) => s.stepId === "cancel_in_cas" && s.state === "started")
        ) {
          pauseNextClaimCas = false;
          casCommittedResolve();
          await casRelease;
        }
        return committed;
      },
    };

    const agentSpy = vi.fn(async () => ({ resultSummary: "must_never_dispatch" }));
    const engineA = new ManagedWorkflowEngine({
      definitionRegistry: registry,
      workflowState: controlledState,
      idempotencyStore: new InMemoryIdempotencyStore(),
      nowMsProvider: () => nowMs,
      agentWorker: { executeStep: agentSpy },
    });
    const engineB = new ManagedWorkflowEngine({
      definitionRegistry: registry,
      workflowState: controlledState,
      idempotencyStore: new InMemoryIdempotencyStore(),
      nowMsProvider: () => nowMs,
    });

    const started = await engineA.start(
      "tenant-a",
      "generic-approval-flow",
      { requestCode: "C5-C" },
      "k-c5-c",
      "c-c5-c"
    );

    const advancePromise = engineA.advanceStep("tenant-a", started.id);
    await casCommitted;

    nowMs += 2_000;
    const cancelled = await engineB.cancel("tenant-a", started.id, "operator_cancelled_during_cas");
    expect(cancelled.status).toBe("cancelled");

    casReleaseResolve();
    await expect(advancePromise).rejects.toThrow("concurrent_state_change:cancelled");
    expect(agentSpy).not.toHaveBeenCalled();

    const finalState = await backingState.get("tenant-a", started.id);
    expect(finalState?.status).toBe("cancelled");
  });

  it("Test D: preserves normal full-budget timeout behavior, terminal-state protection, and cleanup when CAS completes immediately", async () => {
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    const setTimeoutSpy = vi.spyOn(globalThis, "setTimeout");
    const clearTimeoutSpy = vi.spyOn(globalThis, "clearTimeout");
    try {
      let nowMs = Date.UTC(2026, 0, 1, 3, 0, 0);
      const backingState = new InMemoryWorkflowState(() => new Date(nowMs).toISOString());
      const registry = new InMemoryWorkflowDefinitionRegistry();
      registry.register(
        makeBaseDefinition({
          status: "approved",
          defaultTimeoutMs: 60_000,
          steps: [
            { id: "normal_step", type: "agent", targetRef: "agent-c5-normal", timeoutMs: 5_000 },
            { id: "finish", type: "end" },
          ],
          transitions: [{ from: "normal_step", to: "finish" }],
        })
      );

      let capturedSignal: AbortSignal | undefined;
      let workerEnteredResolve!: () => void;
      const workerEntered = new Promise<void>((r) => {
        workerEnteredResolve = r;
      });
      const engine = new ManagedWorkflowEngine({
        definitionRegistry: registry,
        workflowState: backingState,
        idempotencyStore: new InMemoryIdempotencyStore(),
        nowMsProvider: () => nowMs,
        agentWorker: {
          executeStep(req) {
            capturedSignal = req.abortSignal;
            workerEnteredResolve();
            return new Promise<never>(() => {
              // Hangs until 5,000ms timer fires.
            });
          },
        },
      });
      const peerCanceller = new ManagedWorkflowEngine({
        definitionRegistry: registry,
        workflowState: backingState,
        idempotencyStore: new InMemoryIdempotencyStore(),
        nowMsProvider: () => nowMs,
      });

      const started = await engine.start(
        "tenant-a",
        "generic-approval-flow",
        { requestCode: "C5-D" },
        "k-c5-d",
        "c-c5-d"
      );

      const callsBefore = setTimeoutSpy.mock.calls.length;
      const advancePromise = engine.advanceStep("tenant-a", started.id);
      advancePromise.catch(() => undefined);
      await workerEntered;

      const stepDelay = setTimeoutSpy.mock.calls.slice(callsBefore).map((c) => Number(c[1]));
      expect(stepDelay).toContain(5_000);

      nowMs += 4_999;
      await vi.advanceTimersByTimeAsync(4_999);
      expect(capturedSignal?.aborted).toBe(false);

      nowMs += 1;
      await vi.advanceTimersByTimeAsync(1);
      await expect(advancePromise).rejects.toThrow("step_timeout_expired");
      expect(capturedSignal?.aborted).toBe(true);

      const createdHandles = setTimeoutSpy.mock.results.slice(callsBefore).map((r) => r.value);
      for (const handle of createdHandles) {
        expect(clearTimeoutSpy).toHaveBeenCalledWith(handle);
      }

      const finalState = await backingState.get("tenant-a", started.id);
      expect(finalState?.status).toBe("expired");
      await expect(peerCanceller.cancel("tenant-a", started.id, "late_cancel_after_expire")).rejects.toThrow(
        "cannot_cancel_terminal_expired"
      );
    } finally {
      setTimeoutSpy.mockRestore();
      clearTimeoutSpy.mockRestore();
      vi.useRealTimers();
    }
  });
});
