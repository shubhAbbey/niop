import crypto from "node:crypto";
import type {
  AuditEvent,
  AuditSinkPort,
  ToolExecutionBrokerPort,
} from "@niop/core-contracts";
import type { IdempotencyStore } from "@niop/storage-ports";
import {
  canonicalJsonStringify,
  clonePlainSafe,
  computeSha256Hex,
  deepFreezeValue,
  inspectPlainRecord,
  isValidCanonicalId,
  validatePayloadAgainstWorkflowSchema,
  type ValidatedWorkflowDefinition,
  type WorkflowStepSpec,
} from "./definition.js";
import {
  InMemoryIdempotencyStore,
  InMemoryWorkflowState,
  type WorkflowApprovedActionBinding,
  type WorkflowCompensationEntry,
  type WorkflowExecution,
  type WorkflowExecutionRecord,
  type WorkflowMockNotice,
  type WorkflowPendingApprovalMetadata,
  type WorkflowSideEffectStatus,
  type WorkflowStatePort,
  type WorkflowStatus,
  type WorkflowStepExecutionRecord,
  type WorkflowTransitionRecord,
} from "./idempotency.js";

export type WorkflowEngineErrorCode =
  | "validation_failed"
  | "workflow_not_found"
  | "workflow_not_approved"
  | "execution_not_found"
  | "execution_already_exists"
  | "illegal_state_transition"
  | "invalid_transition_target"
  | "idempotency_conflict"
  | "invalid_resume_event"
  | "execution_timeout"
  | "retry_not_eligible"
  | "retry_attempts_exhausted"
  | "non_idempotent_retry_forbidden"
  | "step_already_in_progress"
  | "cancellation_forbidden"
  | "agent_state_mutation_forbidden"
  | "agent_worker_not_configured"
  | "unsupported_step_execution"
  | "tool_broker_not_configured"
  | "approval_not_verified"
  | "internal_error";

export class WorkflowEngineError extends Error {
  readonly code: WorkflowEngineErrorCode;
  readonly reason: string;

  constructor(code: WorkflowEngineErrorCode, reason: string) {
    super(`${code}:${reason}`);
    this.name = "WorkflowEngineError";
    this.code = code;
    this.reason = reason;
  }
}

export const WORKFLOW_TERMINAL_STATES: ReadonlySet<WorkflowStatus> = new Set<WorkflowStatus>([
  "completed",
  "failed",
  "rejected",
  "expired",
  "cancelled",
]);

export const WORKFLOW_ALLOWED_TRANSITIONS: Readonly<Record<WorkflowStatus, readonly WorkflowStatus[]>> =
  Object.freeze({
    created: ["queued", "cancelled", "failed", "expired"],
    queued: ["running", "cancelled", "failed", "expired"],
    pending: ["running", "cancelled", "failed", "expired"],
    running: [
      "waiting_approval",
      "waiting_external",
      "retry_scheduled",
      "completed",
      "failed",
      "cancelled",
      "expired",
    ],
    waiting_approval: ["running", "rejected", "expired", "cancelled", "failed"],
    waiting_external: ["running", "failed", "expired", "cancelled"],
    retry_scheduled: ["running", "failed", "expired", "cancelled"],
    completed: [],
    failed: [],
    rejected: [],
    expired: [],
    cancelled: [],
  });

const AGENT_FORBIDDEN_OUTPUT_FIELDS = new Set([
  "status",
  "tenantId",
  "actorId",
  "roles",
  "permissions",
  "entitlements",
  "approved",
  "isApproved",
  "currentStep",
  "idempotencyKey",
  "workflowVersion",
  "definitionDigest",
]);

const VALID_APPROVAL_DECISION_STATUSES = new Set([
  "approved",
  "rejected",
  "expired",
  "pending",
  "cancelled",
]);

const MAX_SAFE_TIMER_MS = 2_147_483_647;

function sanitizeMessageText(raw: string): string {
  const firstLine = raw.split(/[\r\n]/)[0] ?? "";
  const redacted = firstLine
    .replace(/(bearer\s+)[A-Za-z0-9._-]+/gi, "$1[REDACTED]")
    .replace(/(token|secret|password|apikey|api_key)\s*[:=]\s*\S+/gi, "$1=[REDACTED]");
  const trimmed = redacted.trim();
  if (!trimmed) {
    return "workflow_operation_failed";
  }
  return trimmed.length <= 160 ? trimmed : `${trimmed.slice(0, 157)}...`;
}

function validateOptionalBindingString(value: unknown, label: string): string | undefined {
  if (value === undefined) {
    return undefined;
  }
  if (typeof value !== "string") {
    throw new WorkflowEngineError("validation_failed", `invalid_${label}`);
  }
  const trimmed = value.trim();
  if (!trimmed || trimmed !== value || trimmed.length > 256 || /[\r\n\0]/.test(value)) {
    throw new WorkflowEngineError("validation_failed", `invalid_${label}`);
  }
  return trimmed;
}

/**
 * Computes deterministic payload and action digests binding tenant, execution, workflow,
 * step, target tool, resource, and canonical JSON payload. Fails closed on non-canonical payloads.
 */
export function computeCanonicalActionDigest(input: {
  readonly tenantId: string;
  readonly executionId: string;
  readonly workflowId: string;
  readonly workflowVersion: string;
  readonly stepId: string;
  readonly toolId?: string;
  readonly resourceId?: string;
  readonly actionInput: unknown;
}): { readonly actionDigest: string; readonly payloadDigest: string } {
  if (
    !isValidCanonicalId(input.tenantId) ||
    !isValidCanonicalId(input.executionId) ||
    !isValidCanonicalId(input.workflowId) ||
    !isValidCanonicalId(input.stepId)
  ) {
    throw new WorkflowEngineError("validation_failed", "invalid_action_binding_identifiers");
  }
  const workflowVersion = validateOptionalBindingString(input.workflowVersion, "workflow_version");
  if (!workflowVersion) {
    throw new WorkflowEngineError("validation_failed", "invalid_workflow_version");
  }
  const toolId = validateOptionalBindingString(input.toolId, "tool_id");
  const resourceId = validateOptionalBindingString(input.resourceId, "resource_id");

  let payloadDigest: string;
  try {
    const safePayload = clonePlainSafe(input.actionInput);
    const canonicalPayload = canonicalJsonStringify(safePayload);
    payloadDigest = computeSha256Hex(canonicalPayload);
  } catch (err) {
    if (err instanceof WorkflowEngineError) {
      throw err;
    }
    throw new WorkflowEngineError("validation_failed", "non_canonical_action_payload");
  }

  const actionDigest = computeSha256Hex(
    canonicalJsonStringify({
      tenantId: input.tenantId,
      executionId: input.executionId,
      workflowId: input.workflowId,
      workflowVersion,
      stepId: input.stepId,
      toolId: toolId ?? null,
      resourceId: resourceId ?? null,
      payloadDigest,
    })
  );

  return { actionDigest, payloadDigest };
}

export interface WorkflowDefinitionLookupPort {
  get(workflowId: string, version?: string): ValidatedWorkflowDefinition<unknown> | undefined;
}

export interface WorkflowAgentWorkerPort {
  executeStep(input: {
    readonly tenantId: string;
    readonly workflowId: string;
    readonly workflowVersion: string;
    readonly executionId: string;
    readonly stepId: string;
    readonly targetRef?: string;
    readonly input: unknown;
    readonly abortSignal?: AbortSignal;
  }): Promise<Readonly<Record<string, unknown>>>;
}

export interface WorkflowApprovalVerificationResult {
  readonly valid: boolean;
  readonly reason?: string;
  readonly approvalId?: string;
  readonly tenantId?: string;
  readonly executionId?: string;
  readonly stepId?: string;
  readonly actionDigest?: string;
  readonly status?: "approved" | "rejected" | "expired" | "pending" | "cancelled";
  readonly approved?: boolean;
  readonly expiresAt?: string;
  readonly approverId?: string;
}

export interface WorkflowApprovalVerifierPort {
  verifyDecision(input: {
    readonly tenantId: string;
    readonly executionId: string;
    readonly approvalId: string;
    readonly approved: boolean;
    readonly expectedActionDigest: string;
    readonly approvalProof?: unknown;
  }): Promise<WorkflowApprovalVerificationResult>;
}

export interface WorkflowEnginePort {
  start<TInput>(
    tenantId: string,
    workflowId: string,
    input: TInput,
    idempotencyKey: string,
    correlationId: string
  ): Promise<WorkflowExecution>;
  resumeAfterApproval(
    tenantId: string,
    executionId: string,
    approvalId: string,
    approved: boolean
  ): Promise<WorkflowExecution>;
  cancel(tenantId: string, executionId: string, reason: string): Promise<WorkflowExecution>;
}

export interface StartWorkflowExecutionInput<TInput = unknown> {
  readonly tenantId: string;
  readonly workflowId: string;
  readonly version?: string;
  readonly input: TInput;
  readonly idempotencyKey: string;
  readonly correlationId: string;
  readonly causationId?: string;
}

export interface StartWorkflowExecutionResult {
  readonly execution: WorkflowExecutionRecord;
  readonly idempotentReplay: boolean;
}

export interface ResumeWaitEvent {
  readonly eventId: string;
  readonly waitToken?: string;
  readonly payload?: Readonly<Record<string, unknown>>;
}

export interface ResumeWorkflowResult {
  readonly execution: WorkflowExecutionRecord;
  readonly duplicateEvent: boolean;
}

export interface StepFailureReport {
  readonly code: string;
  readonly message: string;
  readonly transient: boolean;
}

export interface AdvanceStepInput {
  readonly nextStepId?: string;
  readonly conditionResult?: string;
  readonly stepOutput?: Readonly<Record<string, unknown>>;
  readonly actionDigest?: string;
  readonly approvalId?: string;
  readonly toolId?: string;
  readonly resourceId?: string;
}

export interface ManagedWorkflowEngineOptions {
  readonly definitionRegistry: WorkflowDefinitionLookupPort;
  readonly workflowState?: WorkflowStatePort;
  readonly idempotencyStore?: IdempotencyStore;
  readonly agentWorker?: WorkflowAgentWorkerPort;
  readonly toolBroker?: ToolExecutionBrokerPort;
  readonly approvalVerifier?: WorkflowApprovalVerifierPort;
  readonly auditSink?: AuditSinkPort;
  readonly nowMsProvider?: () => number;
  readonly jitterProvider?: () => number;
  readonly idGenerator?: () => string;
}

function getValidatedDefinition(
  registry: WorkflowDefinitionLookupPort,
  workflowId: string,
  version?: string
): ValidatedWorkflowDefinition<unknown> {
  const def = registry.get(workflowId, version);
  if (!def) {
    throw new WorkflowEngineError("workflow_not_found", `${workflowId}@${version ?? "latest"}`);
  }
  return def;
}

function assertValidTransition(from: WorkflowStatus, to: WorkflowStatus): void {
  const allowed = WORKFLOW_ALLOWED_TRANSITIONS[from] ?? [];
  if (!allowed.includes(to)) {
    throw new WorkflowEngineError("illegal_state_transition", `${from}_to_${to}`);
  }
}

function isStepRetryEligibleForSideEffects(step: WorkflowStepSpec): boolean {
  if (step.idempotencyStrategy === "non_idempotent") {
    return false;
  }
  if (
    step.idempotencyStrategy === "idempotency_key" ||
    step.idempotencyStrategy === "reconciliation" ||
    step.idempotencyStrategy === "read_only"
  ) {
    return true;
  }
  if (step.idempotent === true) {
    return true;
  }
  if (step.type === "condition" || step.type === "transform") {
    return step.idempotent !== false;
  }
  return false;
}

function stepProducesTrackableSideEffect(step: WorkflowStepSpec): boolean {
  if (step.type === "tool") {
    return true;
  }
  if (step.type === "agent" && step.compensationHook?.reversible === true) {
    return true;
  }
  return false;
}

function computeStepDeadlineIso(
  nowMs: number,
  overallTimeoutAt: string | undefined,
  definition: ValidatedWorkflowDefinition<unknown>,
  step: WorkflowStepSpec
): string {
  const maxStepMs = definition.timeoutPolicy.maxStepDurationMs ?? definition.timeoutPolicy.maxDurationMs;
  const effectiveStepMs = Math.min(step.timeoutMs ?? maxStepMs, maxStepMs, definition.timeoutPolicy.maxDurationMs);
  const overallMs = overallTimeoutAt ? Date.parse(overallTimeoutAt) : Number.POSITIVE_INFINITY;
  const boundedMs = Number.isFinite(overallMs)
    ? Math.min(nowMs + effectiveStepMs, overallMs)
    : nowMs + effectiveStepMs;
  return new Date(boundedMs).toISOString();
}

function computeWaitDeadlineIso(
  nowMs: number,
  overallTimeoutAt: string | undefined,
  definition: ValidatedWorkflowDefinition<unknown>,
  step: WorkflowStepSpec
): string {
  const maxWaitMs = definition.timeoutPolicy.maxWaitDurationMs ?? definition.timeoutPolicy.maxDurationMs;
  const effectiveWaitMs = Math.min(step.timeoutMs ?? maxWaitMs, maxWaitMs, definition.timeoutPolicy.maxDurationMs);
  const overallMs = overallTimeoutAt ? Date.parse(overallTimeoutAt) : Number.POSITIVE_INFINITY;
  const boundedMs = Number.isFinite(overallMs)
    ? Math.min(nowMs + effectiveWaitMs, overallMs)
    : nowMs + effectiveWaitMs;
  return new Date(boundedMs).toISOString();
}

function extractResourceIdFromPayload(payload: unknown): string | undefined {
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
    return undefined;
  }
  const desc = Object.getOwnPropertyDescriptor(payload, "resourceId");
  if (!desc || "get" in desc || "set" in desc) {
    return undefined;
  }
  return validateOptionalBindingString(desc.value, "resource_id");
}

function findNextStepForActionBinding(
  definition: ValidatedWorkflowDefinition<unknown>,
  step: WorkflowStepSpec
): WorkflowStepSpec | undefined {
  if (step.type === "tool") {
    return step;
  }
  if (step.type !== "approval") {
    return undefined;
  }
  const outbound = definition.transitions.filter((tr) => tr.from === step.id);
  const toolTargets = outbound
    .map((tr) => definition.steps.find((s) => s.id === tr.to))
    .filter((s): s is WorkflowStepSpec => s !== undefined && s.type === "tool");
  if (toolTargets.length === 1) {
    return toolTargets[0];
  }
  return undefined;
}

function getNextVisitIndex(
  records: readonly WorkflowStepExecutionRecord[],
  stepId: string
): number {
  let maxVisit = 0;
  for (const rec of records) {
    if (rec.stepId === stepId && rec.visitIndex > maxVisit) {
      maxVisit = rec.visitIndex;
    }
  }
  return maxVisit + 1;
}

function getNextCompletionSequence(records: readonly WorkflowStepExecutionRecord[]): number {
  let maxSeq = 0;
  for (const rec of records) {
    if (typeof rec.completionSequence === "number" && rec.completionSequence > maxSeq) {
      maxSeq = rec.completionSequence;
    }
  }
  return maxSeq + 1;
}

interface ActiveExecutionController {
  readonly token: symbol;
  readonly tenantId: string;
  readonly executionId: string;
  readonly stepId: string;
  readonly visitIndex: number;
  readonly controller: AbortController;
}

/**
 * Module-private transient controller registry keyed by `WorkflowStatePort` identity.
 * Coordinates cooperative cancellation across engines sharing the same in-process state adapter
 * without duplicating authoritative workflow state (`ADR-008` Option A).
 */
const SHARED_STATE_ACTIVE_CONTROLLERS = new WeakMap<
  WorkflowStatePort,
  Map<string, Map<symbol, ActiveExecutionController>>
>();

function getControllerRegistryForState(
  statePort: WorkflowStatePort
): Map<string, Map<symbol, ActiveExecutionController>> {
  let map = SHARED_STATE_ACTIVE_CONTROLLERS.get(statePort);
  if (!map) {
    map = new Map<string, Map<symbol, ActiveExecutionController>>();
    SHARED_STATE_ACTIVE_CONTROLLERS.set(statePort, map);
  }
  return map;
}

/**
 * Product-agnostic Workflow Engine and Execution Lifecycle manager implementing `WorkflowEnginePort`.
 * Owns validated transitions, bounded retries, enforced timeouts, fail-closed human approval bindings,
 * explicit side-effect compensation tracking, cross-engine active cancellation propagation, atomic
 * step execution claims, and authoritative CAS storage via `WorkflowStatePort` under `ADR-008` Option A.
 */
export class ManagedWorkflowEngine implements WorkflowEnginePort {
  private readonly registry: WorkflowDefinitionLookupPort;
  private readonly state: WorkflowStatePort;
  private readonly idempotencyStore: IdempotencyStore;
  private readonly agentWorker?: WorkflowAgentWorkerPort;
  private readonly toolBroker?: ToolExecutionBrokerPort;
  private readonly approvalVerifier?: WorkflowApprovalVerifierPort;
  private readonly auditSink?: AuditSinkPort;
  private readonly nowMsProvider: () => number;
  private readonly jitterProvider: () => number;
  private readonly idGenerator: () => string;

  private readonly idempotencyLocks = new Map<string, Promise<unknown>>();
  private readonly executionLocks = new Map<string, Promise<unknown>>();

  constructor(options: ManagedWorkflowEngineOptions) {
    if (!options?.definitionRegistry) {
      throw new WorkflowEngineError("validation_failed", "definition_registry_required");
    }
    this.registry = options.definitionRegistry;
    this.nowMsProvider = options.nowMsProvider ?? (() => Date.now());
    this.jitterProvider = options.jitterProvider ?? (() => 0.5);
    this.idGenerator = options.idGenerator ?? (() => crypto.randomUUID());
    const nowIso = () => new Date(this.nowMsProvider()).toISOString();
    if (options.workflowState) {
      if (
        typeof options.workflowState.create !== "function" ||
        typeof options.workflowState.get !== "function" ||
        typeof options.workflowState.update !== "function" ||
        typeof options.workflowState.compareAndSwapUpdate !== "function" ||
        typeof options.workflowState.findByIdempotencyKey !== "function"
      ) {
        throw new WorkflowEngineError(
          "validation_failed",
          "workflow_state_missing_required_atomic_capabilities"
        );
      }
      this.state = options.workflowState;
    } else {
      this.state = new InMemoryWorkflowState(nowIso);
    }
    this.idempotencyStore = options.idempotencyStore ?? new InMemoryIdempotencyStore(nowIso);
    this.agentWorker = options.agentWorker;
    this.toolBroker = options.toolBroker;
    this.approvalVerifier = options.approvalVerifier;
    this.auditSink = options.auditSink;
  }

  private activeControllerKey(tenantId: string, executionId: string): string {
    return `${tenantId}\0${executionId}`;
  }

  private registerActiveExecutionController(control: ActiveExecutionController): void {
    const map = getControllerRegistryForState(this.state);
    const key = this.activeControllerKey(control.tenantId, control.executionId);
    let bucket = map.get(key);
    if (!bucket) {
      bucket = new Map<symbol, ActiveExecutionController>();
      map.set(key, bucket);
    }
    bucket.set(control.token, control);
  }

  private removeActiveExecutionController(
    tenantId: string,
    executionId: string,
    token: symbol
  ): void {
    const map = SHARED_STATE_ACTIVE_CONTROLLERS.get(this.state);
    if (!map) return;
    const key = this.activeControllerKey(tenantId, executionId);
    const bucket = map.get(key);
    if (!bucket) return;
    bucket.delete(token);
    if (bucket.size === 0) {
      map.delete(key);
    }
  }

  private abortActiveExecution(tenantId: string, executionId: string): void {
    const map = SHARED_STATE_ACTIVE_CONTROLLERS.get(this.state);
    if (!map) return;
    const bucket = map.get(this.activeControllerKey(tenantId, executionId));
    if (!bucket) return;
    for (const entry of bucket.values()) {
      if (entry.tenantId === tenantId && entry.executionId === executionId) {
        entry.controller.abort();
      }
    }
  }

  private nowIso(): string {
    return new Date(this.nowMsProvider()).toISOString();
  }

  private async runKeyedLock<T>(
    map: Map<string, Promise<unknown>>,
    lockKey: string,
    fn: () => Promise<T>
  ): Promise<T> {
    const previous = map.get(lockKey) ?? Promise.resolve();
    const current = previous.catch(() => undefined).then(fn);
    const cleanup = current.then(
      () => undefined,
      () => undefined
    );
    map.set(lockKey, cleanup);
    try {
      return await current;
    } finally {
      if (map.get(lockKey) === cleanup) {
        map.delete(lockKey);
      }
    }
  }

  private withIdempotencyLock<T>(
    tenantId: string,
    operationId: string,
    key: string,
    fn: () => Promise<T>
  ): Promise<T> {
    return this.runKeyedLock(this.idempotencyLocks, `${tenantId}\0${operationId}\0${key}`, fn);
  }

  private withExecutionLock<T>(
    tenantId: string,
    executionId: string,
    fn: () => Promise<T>
  ): Promise<T> {
    return this.runKeyedLock(this.executionLocks, `${tenantId}\0${executionId}`, fn);
  }

  private normalizeExecutionRecord(row: WorkflowExecution): WorkflowExecutionRecord {
    const cloned = clonePlainSafe(row) as WorkflowExecution;
    return {
      ...cloned,
      version:
        typeof cloned.version === "number" && Number.isSafeInteger(cloned.version) && cloned.version >= 1
          ? cloned.version
          : 1,
    };
  }

  private async loadExecution(tenantId: string, executionId: string): Promise<WorkflowExecutionRecord> {
    if (!isValidCanonicalId(tenantId) || !isValidCanonicalId(executionId)) {
      throw new WorkflowEngineError("execution_not_found", "invalid_tenant_or_execution_id");
    }
    const found = await this.state.get(tenantId, executionId);
    if (!found || found.tenantId !== tenantId || found.id !== executionId) {
      throw new WorkflowEngineError("execution_not_found", executionId);
    }
    return this.normalizeExecutionRecord(found);
  }

  private async findExecutionByIdempotencyKey(
    tenantId: string,
    idempotencyKey: string
  ): Promise<WorkflowExecutionRecord | undefined> {
    if (typeof this.state.findByIdempotencyKey !== "function") {
      throw new WorkflowEngineError("internal_error", "workflow_state_idempotency_lookup_not_supported");
    }
    const found = await this.state.findByIdempotencyKey(tenantId, idempotencyKey);
    if (found && found.tenantId === tenantId) {
      return this.normalizeExecutionRecord(found);
    }
    return undefined;
  }

  private async atomicCasWrite(
    current: WorkflowExecutionRecord,
    nextRecord: WorkflowExecutionRecord
  ): Promise<WorkflowExecutionRecord> {
    if (typeof this.state.compareAndSwapUpdate !== "function") {
      throw new WorkflowEngineError("internal_error", "workflow_state_cas_not_supported");
    }
    try {
      const updated = await this.state.compareAndSwapUpdate(
        current.tenantId,
        current.id,
        current.version,
        nextRecord
      );
      return this.normalizeExecutionRecord(updated);
    } catch (err) {
      if (err instanceof WorkflowEngineError) {
        throw err;
      }
      const msg = err instanceof Error ? err.message : "storage_cas_failed";
      if (msg.includes("version_conflict")) {
        throw new WorkflowEngineError("illegal_state_transition", "version_conflict");
      }
      if (msg.includes("execution_not_found")) {
        throw new WorkflowEngineError("execution_not_found", current.id);
      }
      throw new WorkflowEngineError("internal_error", sanitizeMessageText(msg));
    }
  }

  private hasSatisfiedCurrentStepGate(
    current: WorkflowExecutionRecord,
    expectedFromStatus: "waiting_approval" | "waiting_external",
    stepId: string
  ): boolean {
    const history = current.transitionHistory ?? [];
    for (let i = history.length - 1; i >= 0; i--) {
      const entry = history[i]!;
      if (entry.stepId !== stepId) {
        return false;
      }
      if (entry.from === expectedFromStatus && entry.to === "running") {
        return true;
      }
    }
    return false;
  }

  private async persistTransition(
    current: WorkflowExecutionRecord,
    nextStatus: WorkflowStatus,
    patch: Partial<WorkflowExecution>,
    reason: string,
    eventId?: string,
    allowRunningStepAdvance = false
  ): Promise<WorkflowExecutionRecord> {
    const isValidStepAdvance =
      allowRunningStepAdvance &&
      current.status === "running" &&
      nextStatus === "running" &&
      typeof patch.currentStep === "string" &&
      patch.currentStep !== current.currentStep;
    if (!isValidStepAdvance && !(current.status === nextStatus && reason === "step_execution_started")) {
      assertValidTransition(current.status, nextStatus);
    }
    const now = this.nowIso();
    const shouldAppendTransition = !(current.status === nextStatus && reason === "step_execution_started");
    const history: WorkflowTransitionRecord[] = shouldAppendTransition
      ? [
          ...(current.transitionHistory ?? []),
          {
            from: current.status,
            to: nextStatus,
            stepId: patch.currentStep ?? current.currentStep,
            reason,
            occurredAt: now,
            ...(eventId !== undefined ? { eventId } : {}),
          },
        ]
      : [...(current.transitionHistory ?? [])];

    const safePatch = clonePlainSafe(patch) as Partial<WorkflowExecution>;
    const merged: Record<string, unknown> = {
      ...current,
      ...safePatch,
      tenantId: current.tenantId,
      id: current.id,
      status: nextStatus,
      transitionHistory: history,
      updatedAt: now,
      version: current.version,
    };

    for (const [k, v] of Object.entries(patch)) {
      if (v === undefined) {
        delete merged[k];
      }
    }

    return this.atomicCasWrite(current, merged as unknown as WorkflowExecutionRecord);
  }

  private async recordAudit(event: Omit<AuditEvent, "id" | "occurredAt">): Promise<void> {
    if (!this.auditSink) return;
    try {
      await this.auditSink.record({
        id: this.idGenerator(),
        occurredAt: this.nowIso(),
        ...event,
      });
    } catch {
      // Audit sink failure never leaks raw errors or mutates execution state.
    }
  }

  private getDefinitionAndExpiredReason(current: WorkflowExecutionRecord): {
    expiredReason?: "execution_expired" | "step_timeout_expired" | "wait_timeout_expired";
    definition: ValidatedWorkflowDefinition<unknown>;
  } {
    const def = getValidatedDefinition(this.registry, current.workflowId, current.workflowVersion);
    if (current.definitionDigest && current.definitionDigest !== def.definitionDigest) {
      throw new WorkflowEngineError("validation_failed", "workflow_definition_digest_mismatch");
    }
    const nowMs = this.nowMsProvider();
    const overallMs = current.timeoutAt ? Date.parse(current.timeoutAt) : Number.NaN;
    if (Number.isFinite(overallMs) && nowMs >= overallMs) {
      return { expiredReason: "execution_expired", definition: def };
    }
    if (current.status === "waiting_approval" || current.status === "waiting_external") {
      const waitMs = current.waitDeadlineAt ? Date.parse(current.waitDeadlineAt) : Number.NaN;
      if (Number.isFinite(waitMs) && nowMs >= waitMs) {
        return { expiredReason: "wait_timeout_expired", definition: def };
      }
    }
    if (current.status === "running" || current.status === "retry_scheduled") {
      const stepMs = current.stepDeadlineAt ? Date.parse(current.stepDeadlineAt) : Number.NaN;
      if (Number.isFinite(stepMs) && nowMs >= stepMs) {
        return { expiredReason: "step_timeout_expired", definition: def };
      }
    }
    return { definition: def };
  }

  private markActiveStepState(
    records: readonly WorkflowStepExecutionRecord[] | undefined,
    stepId: string,
    newState: "timed_out" | "cancelled" | "failed",
    nowIso: string
  ): WorkflowStepExecutionRecord[] {
    const next = [...(records ?? [])];
    for (let i = next.length - 1; i >= 0; i--) {
      const rec = next[i]!;
      if (rec.stepId === stepId && (rec.state === "entered" || rec.state === "started")) {
        next[i] = {
          ...rec,
          state: newState,
          ...(rec.sideEffectStatus === "attempted" ? { sideEffectStatus: "failed" as const } : {}),
          completedAt: nowIso,
        };
        break;
      }
    }
    return next;
  }

  private ensureCurrentStepExecution(
    records: readonly WorkflowStepExecutionRecord[] | undefined,
    step: WorkflowStepSpec,
    executionId: string,
    attemptCount: number,
    nowIso: string,
    allowRetryReset = false
  ): {
    readonly records: WorkflowStepExecutionRecord[];
    readonly index: number;
    readonly activeRecord: WorkflowStepExecutionRecord;
  } {
    const next = [...(records ?? [])];
    const sideEffectRequired = stepProducesTrackableSideEffect(step);
    const requiresCompensation = step.compensationHook?.reversible === true;
    const compRef = step.compensationHook?.compensationStepRef;

    const lastIdx = next.length - 1;
    const lastRec = lastIdx >= 0 ? next[lastIdx] : undefined;
    if (lastRec && lastRec.stepId === step.id) {
      if (lastRec.state === "started") {
        throw new WorkflowEngineError("step_already_in_progress", `step_already_started:${step.id}`);
      }
      if (lastRec.state === "failed" && !allowRetryReset) {
        throw new WorkflowEngineError(
          "retry_not_eligible",
          `step_requires_retry_transition:${step.id}`
        );
      }
      if (lastRec.state === "entered" || (lastRec.state === "failed" && allowRetryReset)) {
        const logicalKey = `${executionId}:${step.id}:${lastRec.visitIndex}`;
        const updated: WorkflowStepExecutionRecord = {
          ...lastRec,
          state: "entered",
          attemptCount,
          logicalIdempotencyKey: logicalKey,
          ...(allowRetryReset ? { startedAt: undefined, completedAt: undefined, sideEffectStatus: "none" as const } : {}),
        };
        next[lastIdx] = updated;
        return { records: next, index: lastIdx, activeRecord: updated };
      }
    }

    const visitIndex = getNextVisitIndex(next, step.id);
    const created: WorkflowStepExecutionRecord = {
      stepId: step.id,
      visitIndex,
      attemptCount,
      state: "entered",
      sideEffectRequired,
      sideEffectStatus: "none",
      requiresCompensation,
      enteredAt: nowIso,
      logicalIdempotencyKey: `${executionId}:${step.id}:${visitIndex}`,
      ...(compRef ? { compensationStepRef: compRef } : {}),
    };
    next.push(created);
    return { records: next, index: next.length - 1, activeRecord: created };
  }

  private buildEnteredStepExecution(
    existing: readonly WorkflowStepExecutionRecord[],
    step: WorkflowStepSpec,
    executionId: string,
    nowIso: string
  ): WorkflowStepExecutionRecord {
    const visitIndex = getNextVisitIndex(existing, step.id);
    return {
      stepId: step.id,
      visitIndex,
      attemptCount: 1,
      state: "entered",
      sideEffectRequired: stepProducesTrackableSideEffect(step),
      sideEffectStatus: "none",
      requiresCompensation: step.compensationHook?.reversible === true,
      enteredAt: nowIso,
      logicalIdempotencyKey: `${executionId}:${step.id}:${visitIndex}`,
      ...(step.compensationHook?.compensationStepRef
        ? { compensationStepRef: step.compensationHook.compensationStepRef }
        : {}),
    };
  }

  private resolveStepActionBindingInput(
    definition: ValidatedWorkflowDefinition<unknown>,
    step: WorkflowStepSpec,
    current: WorkflowExecutionRecord,
    input: AdvanceStepInput,
    bindingStepId: string
  ): {
    readonly toolId?: string;
    readonly resourceId?: string;
    readonly actionInput: unknown;
    readonly actionDigest: string;
    readonly payloadDigest: string;
  } {
    const nextToolStep = findNextStepForActionBinding(definition, step);
    const rawToolId =
      input.toolId ??
      (step.type === "tool"
        ? (step.targetRef ?? step.id)
        : nextToolStep
          ? (nextToolStep.targetRef ?? nextToolStep.id)
          : step.targetRef);
    const toolId = validateOptionalBindingString(rawToolId, "tool_id");

    const rawActionInput =
      input.stepOutput !== undefined
        ? input.stepOutput
        : current.output !== undefined
          ? current.output
          : (current.input ?? {});

    const resourceId =
      input.resourceId !== undefined
        ? validateOptionalBindingString(input.resourceId, "resource_id")
        : extractResourceIdFromPayload(rawActionInput);

    const { actionDigest, payloadDigest } = computeCanonicalActionDigest({
      tenantId: current.tenantId,
      executionId: current.id,
      workflowId: definition.id,
      workflowVersion: definition.version,
      stepId: bindingStepId,
      toolId,
      resourceId,
      actionInput: rawActionInput,
    });

    if (input.actionDigest !== undefined && input.actionDigest !== actionDigest) {
      throw new WorkflowEngineError("validation_failed", "caller_action_digest_mismatch");
    }

    return {
      toolId,
      resourceId,
      actionInput: clonePlainSafe(rawActionInput),
      actionDigest,
      payloadDigest,
    };
  }

  private assertApprovedActionBindingMatches(
    binding: WorkflowApprovedActionBinding,
    current: WorkflowExecutionRecord,
    definition: ValidatedWorkflowDefinition<unknown>,
    step: WorkflowStepSpec,
    input: AdvanceStepInput
  ): void {
    if (
      binding.tenantId !== current.tenantId ||
      binding.executionId !== current.id ||
      binding.workflowId !== definition.id ||
      binding.workflowVersion !== definition.version
    ) {
      throw new WorkflowEngineError("approval_not_verified", "approved_action_binding_scope_mismatch");
    }

    if (binding.expiresAt !== undefined) {
      const expMs = Date.parse(binding.expiresAt);
      if (!Number.isFinite(expMs) || this.nowMsProvider() >= expMs) {
        throw new WorkflowEngineError("approval_not_verified", "approval_expired");
      }
    }

    if (input.approvalId !== undefined && input.approvalId !== binding.approvalId) {
      throw new WorkflowEngineError("approval_not_verified", "approval_id_mismatch");
    }

    const effectiveToolId = validateOptionalBindingString(
      input.toolId ?? (step.type === "tool" ? (step.targetRef ?? step.id) : binding.toolId),
      "tool_id"
    );
    if (binding.toolId !== undefined && effectiveToolId !== binding.toolId) {
      throw new WorkflowEngineError("approval_not_verified", "approved_tool_mismatch");
    }

    const resolved = this.resolveStepActionBindingInput(definition, step, current, input, binding.stepId);
    if (binding.resourceId !== resolved.resourceId) {
      throw new WorkflowEngineError("approval_not_verified", "approved_resource_mismatch");
    }
    if (
      binding.payloadDigest !== resolved.payloadDigest ||
      binding.actionDigest !== resolved.actionDigest
    ) {
      throw new WorkflowEngineError("approval_not_verified", "approved_action_binding_mismatch");
    }
  }

  async getExecution(tenantId: string, executionId: string): Promise<WorkflowExecutionRecord | undefined> {
    if (!isValidCanonicalId(tenantId) || !isValidCanonicalId(executionId)) {
      return undefined;
    }
    const row = await this.state.get(tenantId, executionId);
    if (!row || row.tenantId !== tenantId || row.id !== executionId) {
      return undefined;
    }
    return deepFreezeValue(this.normalizeExecutionRecord(row));
  }

  /**
   * Creates a new workflow execution in `"created"` state without starting it,
   * enforcing tenant scope, approved version status, input schema, and idempotency.
   */
  async createExecution(
    input: StartWorkflowExecutionInput
  ): Promise<StartWorkflowExecutionResult> {
    if (
      !isValidCanonicalId(input.tenantId) ||
      !isValidCanonicalId(input.workflowId) ||
      !isValidCanonicalId(input.idempotencyKey) ||
      !isValidCanonicalId(input.correlationId)
    ) {
      throw new WorkflowEngineError("validation_failed", "invalid_start_identifiers");
    }

    const def = getValidatedDefinition(this.registry, input.workflowId, input.version);
    if (def.status !== "approved") {
      throw new WorkflowEngineError("workflow_not_approved", `${def.id}@${def.version}`);
    }

    const validatedInput = validatePayloadAgainstWorkflowSchema(input.input, def.inputSchema);
    const inputDigest = computeSha256Hex(
      canonicalJsonStringify({
        workflowId: def.id,
        workflowVersion: def.version,
        definitionDigest: def.definitionDigest,
        input: validatedInput,
      })
    );

    return this.withIdempotencyLock(
      input.tenantId,
      "workflow.start",
      input.idempotencyKey,
      async () => {
        const preExisting = await this.findExecutionByIdempotencyKey(
          input.tenantId,
          input.idempotencyKey
        );
        if (preExisting) {
          if (preExisting.inputDigest !== inputDigest) {
            throw new WorkflowEngineError("idempotency_conflict", "conflicting_idempotency_key_reuse");
          }
          return {
            execution: deepFreezeValue(preExisting),
            idempotentReplay: true,
          };
        }

        const reservation = {
          tenantId: input.tenantId,
          operationId: "workflow.start",
          key: input.idempotencyKey,
          inputDigest,
        };
        const reserveStatus = await this.idempotencyStore.reserve(reservation);

        if (reserveStatus === "conflict") {
          throw new WorkflowEngineError("idempotency_conflict", "conflicting_idempotency_key_reuse");
        }
        if (reserveStatus === "already_completed" || reserveStatus === "already_reserved") {
          const existing = await this.findExecutionByIdempotencyKey(
            input.tenantId,
            input.idempotencyKey
          );
          if (!existing || existing.inputDigest !== inputDigest) {
            throw new WorkflowEngineError("idempotency_conflict", "conflicting_idempotency_key_reuse");
          }
          return {
            execution: deepFreezeValue(existing),
            idempotentReplay: true,
          };
        }

        const nowMs = this.nowMsProvider();
        const nowIso = new Date(nowMs).toISOString();
        const timeoutAt = new Date(nowMs + def.timeoutPolicy.maxDurationMs).toISOString();
        const executionId = this.idGenerator();
        const initialRecord: WorkflowExecutionRecord = {
          id: executionId,
          tenantId: input.tenantId,
          workflowId: def.id,
          workflowVersion: def.version,
          definitionDigest: def.definitionDigest,
          status: "created",
          currentStep: def.initialStepId,
          idempotencyKey: input.idempotencyKey,
          correlationId: input.correlationId,
          ...(input.causationId ? { causationId: input.causationId } : {}),
          version: 1,
          attemptCount: 1,
          maxAttempts: def.retryPolicy.maxAttempts,
          timeoutAt,
          consumedEventIds: [],
          stepExecutions: [],
          input: validatedInput,
          inputDigest,
          transitionHistory: [
            {
              from: null,
              to: "created",
              stepId: def.initialStepId,
              reason: "execution_created",
              occurredAt: nowIso,
            },
          ],
          createdAt: nowIso,
          updatedAt: nowIso,
        };

        try {
          await this.state.create(initialRecord);
          await this.idempotencyStore.complete(reservation, executionId);
        } catch (err) {
          const msg = err instanceof Error ? err.message : "";
          if (msg.includes("idempotency_key_already_exists")) {
            const existing = await this.findExecutionByIdempotencyKey(
              input.tenantId,
              input.idempotencyKey
            );
            if (existing && existing.inputDigest === inputDigest) {
              await this.idempotencyStore.complete(reservation, existing.id);
              return {
                execution: deepFreezeValue(existing),
                idempotentReplay: true,
              };
            }
            await this.idempotencyStore.fail(reservation, "idempotency_conflict", false);
            throw new WorkflowEngineError("idempotency_conflict", "conflicting_idempotency_key_reuse");
          }
          await this.idempotencyStore.fail(reservation, "create_failed", true);
          throw err;
        }

        await this.recordAudit({
          tenantId: input.tenantId,
          action: "workflow.execution.created",
          resourceType: "workflow_execution",
          resourceId: executionId,
          outcome: "succeeded",
          correlationId: input.correlationId,
          metadataAllowlist: {
            workflowId: def.id,
            workflowVersion: def.version,
          },
        });

        const stored = await this.loadExecution(input.tenantId, executionId);
        return {
          execution: deepFreezeValue(stored),
          idempotentReplay: false,
        };
      }
    );
  }

  async enqueueExecution(tenantId: string, executionId: string): Promise<WorkflowExecutionRecord> {
    return this.withExecutionLock(tenantId, executionId, async () => {
      const current = await this.loadExecution(tenantId, executionId);
      const { expiredReason } = this.getDefinitionAndExpiredReason(current);
      if (expiredReason) {
        await this.persistTransition(current, "expired", {}, `${expiredReason}_before_enqueue`);
        throw new WorkflowEngineError("execution_timeout", expiredReason);
      }
      const updated = await this.persistTransition(current, "queued", {}, "enqueued");
      return deepFreezeValue(updated);
    });
  }

  async beginExecution(tenantId: string, executionId: string): Promise<WorkflowExecutionRecord> {
    return this.withExecutionLock(tenantId, executionId, async () => {
      const current = await this.loadExecution(tenantId, executionId);
      const { expiredReason, definition } = this.getDefinitionAndExpiredReason(current);
      if (expiredReason) {
        await this.persistTransition(current, "expired", {}, `${expiredReason}_before_start`);
        throw new WorkflowEngineError("execution_timeout", expiredReason);
      }
      const initialStep = definition.steps.find((s) => s.id === current.currentStep);
      if (!initialStep) {
        throw new WorkflowEngineError("validation_failed", `unknown_initial_step:${current.currentStep}`);
      }
      const nowMs = this.nowMsProvider();
      const nowIso = new Date(nowMs).toISOString();
      const initialRecord = this.buildEnteredStepExecution(
        current.stepExecutions ?? [],
        initialStep,
        current.id,
        nowIso
      );
      const stepDeadlineAt = computeStepDeadlineIso(nowMs, current.timeoutAt, definition, initialStep);
      const updated = await this.persistTransition(
        current,
        "running",
        {
          stepExecutions: [...(current.stepExecutions ?? []), initialRecord],
          stepDeadlineAt,
          waitDeadlineAt: undefined,
        },
        "execution_started"
      );
      return deepFreezeValue(updated);
    });
  }

  /**
   * Atomically creates, enqueues, and transitions a workflow execution to `"running"`
   * (`created -> queued -> running`), returning the existing execution safely on duplicate
   * identical idempotency key deliveries.
   */
  async startExecution(input: StartWorkflowExecutionInput): Promise<StartWorkflowExecutionResult> {
    const created = await this.createExecution(input);
    if (created.idempotentReplay) {
      return created;
    }
    const execId = created.execution.id;
    await this.enqueueExecution(input.tenantId, execId);
    const running = await this.beginExecution(input.tenantId, execId);
    return {
      execution: running,
      idempotentReplay: false,
    };
  }

  async start<TInput>(
    tenantId: string,
    workflowId: string,
    input: TInput,
    idempotencyKey: string,
    correlationId: string
  ): Promise<WorkflowExecution> {
    const result = await this.startExecution({
      tenantId,
      workflowId,
      input,
      idempotencyKey,
      correlationId,
    });
    return result.execution;
  }

  /**
   * Executes/advances one step of a `"running"` workflow along validated definition transitions,
   * using two-phase CAS concurrency around async external calls so timeouts and cancellations
   * never deadlock or get overwritten by late results.
   */
  async advanceStep(
    tenantId: string,
    executionId: string,
    input: AdvanceStepInput = {}
  ): Promise<WorkflowExecutionRecord> {
    const inputInspect = inspectPlainRecord(input);
    if (!inputInspect.ok) {
      throw new WorkflowEngineError("validation_failed", `invalid_advance_input:${inputInspect.reason}`);
    }

    type AsyncStepPlan = {
      readonly kind: "agent" | "tool";
      readonly step: WorkflowStepSpec;
      readonly definition: ValidatedWorkflowDefinition<unknown>;
      readonly startedRecord: WorkflowExecutionRecord;
      readonly stepIdx: number;
      readonly remainingMs: number;
      readonly deadlineMs: number;
      readonly bindingInput: {
        readonly toolId?: string;
        readonly resourceId?: string;
        readonly actionInput: unknown;
        readonly actionDigest: string;
        readonly payloadDigest: string;
      };
      readonly logicalIdempotencyKey: string;
      readonly approvalIdForBroker?: string;
      readonly activeControl: ActiveExecutionController;
    };

    const phase1Outcome = await this.withExecutionLock<
      | { readonly done: true; readonly result: WorkflowExecutionRecord }
      | { readonly done: false; readonly plan: AsyncStepPlan }
    >(tenantId, executionId, async () => {
      const current = await this.loadExecution(tenantId, executionId);
      if (WORKFLOW_TERMINAL_STATES.has(current.status) || current.status !== "running") {
        throw new WorkflowEngineError("illegal_state_transition", `cannot_advance_from_${current.status}`);
      }
      const { expiredReason, definition } = this.getDefinitionAndExpiredReason(current);
      if (expiredReason) {
        const nextSteps = this.markActiveStepState(
          current.stepExecutions,
          current.currentStep,
          "timed_out",
          this.nowIso()
        );
        await this.persistTransition(
          current,
          "expired",
          {
            stepExecutions: nextSteps,
            stepDeadlineAt: undefined,
            waitDeadlineAt: undefined,
          },
          expiredReason
        );
        throw new WorkflowEngineError("execution_timeout", expiredReason);
      }

      const step = definition.steps.find((s) => s.id === current.currentStep);
      if (!step) {
        throw new WorkflowEngineError("validation_failed", `unknown_current_step:${current.currentStep}`);
      }

      const nowMs = this.nowMsProvider();
      const nowIso = new Date(nowMs).toISOString();
      const { records: stepRecords, index: stepIdx, activeRecord } = this.ensureCurrentStepExecution(
        current.stepExecutions,
        step,
        current.id,
        current.attemptCount ?? 1,
        nowIso
      );

      if (step.type === "end") {
        const validatedOutput = validatePayloadAgainstWorkflowSchema(
          input.stepOutput ?? current.output ?? {},
          definition.outputSchema
        );
        stepRecords[stepIdx] = {
          ...activeRecord,
          state: "completed",
          sideEffectStatus: "none",
          requiresCompensation: false,
          completedAt: nowIso,
          completionSequence: getNextCompletionSequence(stepRecords),
        };
        const completed = await this.persistTransition(
          current,
          "completed",
          {
            output: validatedOutput,
            completedAt: nowIso,
            stepExecutions: stepRecords,
            stepDeadlineAt: undefined,
            waitDeadlineAt: undefined,
            approvedActionBinding: undefined,
          },
          "workflow_completed"
        );
        return { done: true, result: deepFreezeValue(completed) };
      }

      const approvalGateSatisfied =
        this.hasSatisfiedCurrentStepGate(current, "waiting_approval", step.id) &&
        current.approvedActionBinding !== undefined;

      if ((step.type === "approval" || step.requiresApproval === true) && !approvalGateSatisfied) {
        const bindingInput = this.resolveStepActionBindingInput(definition, step, current, input, step.id);
        const pendingMeta: WorkflowPendingApprovalMetadata = {
          tenantId: current.tenantId,
          executionId: current.id,
          workflowId: definition.id,
          workflowVersion: definition.version,
          definitionDigest: definition.definitionDigest,
          stepId: step.id,
          ...(bindingInput.toolId ? { toolId: bindingInput.toolId } : {}),
          ...(bindingInput.resourceId ? { resourceId: bindingInput.resourceId } : {}),
          payloadDigest: bindingInput.payloadDigest,
          actionDigest: bindingInput.actionDigest,
          requiresHumanApproval: true,
          requestedAt: nowIso,
        };
        const waitDeadlineAt = computeWaitDeadlineIso(nowMs, current.timeoutAt, definition, step);
        const waiting = await this.persistTransition(
          current,
          "waiting_approval",
          {
            waitType: "approval",
            waitReason: `approval_required:${step.id}`,
            waitDeadlineAt,
            stepDeadlineAt: undefined,
            pendingApprovalMetadata: pendingMeta,
            stepExecutions: stepRecords,
            ...(input.stepOutput !== undefined ? { output: bindingInput.actionInput } : {}),
          },
          "step_requires_human_approval"
        );
        return { done: true, result: deepFreezeValue(waiting) };
      }

      if (current.approvedActionBinding && (step.type === "approval" || step.type === "tool")) {
        this.assertApprovedActionBindingMatches(
          current.approvedActionBinding,
          current,
          definition,
          step,
          input
        );
      }

      const externalGateSatisfied = this.hasSatisfiedCurrentStepGate(current, "waiting_external", step.id);
      if (step.type === "wait" && !externalGateSatisfied) {
        const waitToken = this.idGenerator();
        const waitDeadlineAt = computeWaitDeadlineIso(nowMs, current.timeoutAt, definition, step);
        const waiting = await this.persistTransition(
          current,
          "waiting_external",
          {
            waitType: "external",
            waitToken,
            waitReason: `waiting_external:${step.id}`,
            waitDeadlineAt,
            stepDeadlineAt: undefined,
            stepExecutions: stepRecords,
          },
          "step_waiting_external"
        );
        return { done: true, result: deepFreezeValue(waiting) };
      }

      const bindingInput = this.resolveStepActionBindingInput(
        definition,
        step,
        current,
        input,
        current.approvedActionBinding?.stepId ?? step.id
      );

      const failCurrentStep = async (
        code: WorkflowEngineErrorCode,
        reason: string
      ): Promise<never> => {
        stepRecords[stepIdx] = {
          ...activeRecord,
          state: "failed",
          sideEffectStatus: "none",
          requiresCompensation: false,
          completedAt: nowIso,
        };
        await this.persistTransition(
          current,
          "failed",
          {
            stepExecutions: stepRecords,
            stepDeadlineAt: undefined,
            waitDeadlineAt: undefined,
            sanitizedFailure: {
              code,
              message: sanitizeMessageText(reason),
              stepId: step.id,
              transient: false,
              occurredAt: nowIso,
            },
          },
          code
        );
        throw new WorkflowEngineError(code, reason);
      };

      const startAsyncExternalPlan = async (kind: "agent" | "tool"): Promise<AsyncStepPlan> => {
        const effectiveDeadlineStr =
          current.stepDeadlineAt ?? computeStepDeadlineIso(nowMs, current.timeoutAt, definition, step);
        const stepDeadlineMs = Date.parse(effectiveDeadlineStr);
        const overallMs = current.timeoutAt ? Date.parse(current.timeoutAt) : Number.POSITIVE_INFINITY;
        const effectiveDeadlineMs = Math.min(stepDeadlineMs, overallMs);
        const remainingMs = effectiveDeadlineMs - nowMs;
        if (!Number.isFinite(remainingMs) || remainingMs <= 0) {
          const timedSteps = this.markActiveStepState(stepRecords, step.id, "timed_out", nowIso);
          await this.persistTransition(
            current,
            "expired",
            { stepExecutions: timedSteps, stepDeadlineAt: undefined },
            "step_timeout_expired"
          );
          throw new WorkflowEngineError("execution_timeout", "step_timeout_expired");
        }

        if (activeRecord.state !== "entered") {
          throw new WorkflowEngineError(
            "step_already_in_progress",
            `step_not_claimable:${step.id}:${activeRecord.state}`
          );
        }

        const hasSideEffect = activeRecord.sideEffectRequired;
        stepRecords[stepIdx] = {
          ...activeRecord,
          state: "started",
          startedAt: nowIso,
          sideEffectStatus: hasSideEffect ? "attempted" : "none",
        };
        const activeControl: ActiveExecutionController = {
          token: Symbol("active_execution_control"),
          tenantId: current.tenantId,
          executionId: current.id,
          stepId: step.id,
          visitIndex: activeRecord.visitIndex,
          controller: new AbortController(),
        };
        this.registerActiveExecutionController(activeControl);

        let startedRecord: WorkflowExecutionRecord;
        try {
          startedRecord = await this.persistTransition(
            current,
            "running",
            {
              stepExecutions: stepRecords,
              stepDeadlineAt: effectiveDeadlineStr,
            },
            "step_execution_started"
          );
        } catch (casErr) {
          this.removeActiveExecutionController(current.tenantId, current.id, activeControl.token);
          throw casErr;
        }

        // Re-verify authoritative state and abort signal after CAS resolves so concurrent
        // cancellation/timeout during the CAS window never dispatches work for terminal/stale state.
        let postClaimRemainingMs: number;
        try {
          const postClaimState = await this.loadExecution(current.tenantId, current.id);
          if (postClaimState.status === "expired") {
            throw new WorkflowEngineError("execution_timeout", "execution_expired_during_step");
          }
          if (
            WORKFLOW_TERMINAL_STATES.has(postClaimState.status) ||
            postClaimState.status !== "running" ||
            postClaimState.version !== startedRecord.version
          ) {
            throw new WorkflowEngineError(
              "illegal_state_transition",
              `concurrent_state_change:${postClaimState.status}`
            );
          }
          if (activeControl.controller.signal.aborted) {
            throw new WorkflowEngineError(
              "illegal_state_transition",
              "concurrent_state_change:cancelled"
            );
          }
          const postClaimNowMs = this.nowMsProvider();
          postClaimRemainingMs = effectiveDeadlineMs - postClaimNowMs;
          if (!Number.isFinite(postClaimRemainingMs) || postClaimRemainingMs <= 0) {
            const timedSteps = this.markActiveStepState(
              postClaimState.stepExecutions,
              step.id,
              "timed_out",
              new Date(postClaimNowMs).toISOString()
            );
            await this.persistTransition(
              postClaimState,
              "expired",
              {
                stepExecutions: timedSteps,
                stepDeadlineAt: undefined,
                waitDeadlineAt: undefined,
              },
              "step_timeout_expired"
            );
            throw new WorkflowEngineError("execution_timeout", "step_timeout_expired");
          }
        } catch (postClaimErr) {
          this.removeActiveExecutionController(current.tenantId, current.id, activeControl.token);
          throw postClaimErr;
        }

        return {
          kind,
          step,
          definition,
          startedRecord,
          stepIdx,
          remainingMs: postClaimRemainingMs,
          deadlineMs: effectiveDeadlineMs,
          bindingInput,
          logicalIdempotencyKey: activeRecord.logicalIdempotencyKey ?? `${current.id}:${step.id}:${activeRecord.visitIndex}`,
          approvalIdForBroker: current.approvedActionBinding?.approvalId ?? input.approvalId,
          activeControl,
        };
      };

      switch (step.type) {
        case "agent": {
          if (!this.agentWorker) {
            return await failCurrentStep("agent_worker_not_configured", `step_requires_agent_worker:${step.id}`);
          }
          return { done: false, plan: await startAsyncExternalPlan("agent") };
        }
        case "tool": {
          if (!this.toolBroker) {
            return await failCurrentStep("tool_broker_not_configured", `step_requires_m108_broker:${step.id}`);
          }
          return { done: false, plan: await startAsyncExternalPlan("tool") };
        }
        case "notification": {
          return await failCurrentStep(
            "unsupported_step_execution",
            `notification_execution_not_supported:${step.id}`
          );
        }
        case "human_task": {
          return await failCurrentStep(
            "unsupported_step_execution",
            `human_task_execution_not_supported:${step.id}`
          );
        }
        case "transform":
        case "condition":
        case "approval":
        case "wait": {
          const completedStepRecords = [...stepRecords];
          completedStepRecords[stepIdx] = {
            ...activeRecord,
            state: "completed",
            sideEffectStatus: "none",
            requiresCompensation: false,
            completedAt: nowIso,
            completionSequence: getNextCompletionSequence(completedStepRecords),
          };

          const finished = await this.completeStepTransitionLocked(
            current,
            definition,
            step,
            input,
            input.stepOutput,
            current.mockNotices ?? [],
            completedStepRecords,
            nowMs,
            false
          );
          return { done: true, result: deepFreezeValue(finished) };
        }
        default: {
          return await failCurrentStep(
            "unsupported_step_execution",
            `unsupported_step_type:${String((step as WorkflowStepSpec).type)}`
          );
        }
      }
    });

    if (phase1Outcome.done) {
      return phase1Outcome.result;
    }

    const { plan } = phase1Outcome;
    const abortController = plan.activeControl.controller;
    let timerFired = false;
    let timerHandle: ReturnType<typeof setTimeout> | undefined;
    let workerResult: unknown;
    let workerError: unknown;

    try {
      if (abortController.signal.aborted) {
        throw new WorkflowEngineError("cancellation_forbidden", "execution_cancelled");
      }

      const timerPromise = new Promise<never>((_, reject) => {
        const delay = Math.max(0, Math.min(plan.remainingMs, MAX_SAFE_TIMER_MS));
        timerHandle = setTimeout(() => {
          timerFired = true;
          abortController.abort();
          reject(new WorkflowEngineError("execution_timeout", "step_timeout_expired"));
        }, delay);
        timerHandle.unref?.();
      });

      const executePromise =
        plan.kind === "agent"
          ? Promise.resolve(
              this.agentWorker!.executeStep({
                tenantId: plan.startedRecord.tenantId,
                workflowId: plan.startedRecord.workflowId,
                workflowVersion: plan.startedRecord.workflowVersion ?? plan.definition.version,
                executionId: plan.startedRecord.id,
                stepId: plan.step.id,
                targetRef: plan.step.targetRef,
                input: clonePlainSafe(plan.bindingInput.actionInput),
                abortSignal: abortController.signal,
              })
            )
          : Promise.resolve(
              this.toolBroker!.execute({
                tenantContext: {
                  tenantId: plan.startedRecord.tenantId,
                  actorId: "workflow_engine",
                  roles: [],
                  channel: "workflow",
                  correlationId: plan.startedRecord.correlationId ?? plan.startedRecord.id,
                },
                executionId: plan.startedRecord.id,
                toolId: plan.bindingInput.toolId ?? plan.step.targetRef ?? plan.step.id,
                idempotencyKey: plan.logicalIdempotencyKey,
                input: clonePlainSafe(plan.bindingInput.actionInput),
                ...(plan.bindingInput.resourceId ? { resourceId: plan.bindingInput.resourceId } : {}),
                ...(plan.approvalIdForBroker ? { approvalRequestId: plan.approvalIdForBroker } : {}),
              })
            );

      // Attach defensive handlers so neither racing branch causes unhandled rejection warnings.
      executePromise.catch(() => undefined);
      timerPromise.catch(() => undefined);

      workerResult = await Promise.race([executePromise, timerPromise]);
    } catch (err) {
      workerError = err;
    } finally {
      if (timerHandle !== undefined) {
        clearTimeout(timerHandle);
      }
      this.removeActiveExecutionController(
        tenantId,
        executionId,
        plan.activeControl.token
      );
    }

    return this.withExecutionLock(tenantId, executionId, async () => {
      const fresh = await this.loadExecution(tenantId, executionId);
      if (fresh.version !== plan.startedRecord.version || fresh.status !== "running") {
        if (fresh.status === "expired") {
          throw new WorkflowEngineError("execution_timeout", "execution_expired_during_step");
        }
        throw new WorkflowEngineError(
          "illegal_state_transition",
          `concurrent_state_change:${fresh.status}`
        );
      }

      const finishNowMs = this.nowMsProvider();
      const finishNowIso = new Date(finishNowMs).toISOString();
      const overallMs = fresh.timeoutAt ? Date.parse(fresh.timeoutAt) : Number.POSITIVE_INFINITY;
      const elapsedTimeout = timerFired || finishNowMs >= Math.min(plan.deadlineMs, overallMs);
      const nextStepRecords = [...(fresh.stepExecutions ?? [])];
      const currentRec = nextStepRecords[plan.stepIdx];

      if (elapsedTimeout) {
        if (currentRec) {
          nextStepRecords[plan.stepIdx] = {
            ...currentRec,
            state: "timed_out",
            ...(currentRec.sideEffectRequired ? { sideEffectStatus: "failed" as const } : {}),
            completedAt: finishNowIso,
          };
        }
        await this.persistTransition(
          fresh,
          "expired",
          {
            stepExecutions: nextStepRecords,
            stepDeadlineAt: undefined,
            waitDeadlineAt: undefined,
          },
          "step_timeout_expired"
        );
        throw new WorkflowEngineError("execution_timeout", "step_timeout_expired");
      }

      if (workerError !== undefined) {
        const rawMsg = workerError instanceof Error ? workerError.message : "external_step_failed";
        const sanitizedMsg = sanitizeMessageText(rawMsg);
        const failureCode =
          workerError instanceof WorkflowEngineError ? workerError.code : "validation_failed";
        if (currentRec) {
          nextStepRecords[plan.stepIdx] = {
            ...currentRec,
            state: "failed",
            ...(currentRec.sideEffectRequired ? { sideEffectStatus: "failed" as const } : {}),
            completedAt: finishNowIso,
          };
        }
        await this.persistTransition(
          fresh,
          "failed",
          {
            stepExecutions: nextStepRecords,
            stepDeadlineAt: undefined,
            waitDeadlineAt: undefined,
            sanitizedFailure: {
              code: failureCode,
              message: sanitizedMsg,
              stepId: plan.step.id,
              transient: false,
              occurredAt: finishNowIso,
            },
          },
          failureCode
        );
        if (workerError instanceof WorkflowEngineError) {
          throw workerError;
        }
        throw new WorkflowEngineError("validation_failed", sanitizedMsg);
      }

      const mockNotices: WorkflowMockNotice[] = [...(fresh.mockNotices ?? [])];
      let producedOutput: unknown = input.stepOutput;

      if (plan.kind === "agent") {
        const inspected = inspectPlainRecord(workerResult);
        const rejectForbiddenAgent = async (reason: string): Promise<never> => {
          if (currentRec) {
            nextStepRecords[plan.stepIdx] = {
              ...currentRec,
              state: "failed",
              sideEffectStatus: currentRec.sideEffectRequired ? "failed" : "none",
              completedAt: finishNowIso,
            };
            await this.persistTransition(
              fresh,
              "running",
              { stepExecutions: nextStepRecords },
              "step_execution_started"
            );
          }
          throw new WorkflowEngineError("agent_state_mutation_forbidden", reason);
        };
        if (!inspected.ok) {
          await rejectForbiddenAgent(inspected.reason);
        } else {
          for (const key of Object.keys(inspected.values)) {
            if (AGENT_FORBIDDEN_OUTPUT_FIELDS.has(key)) {
              await rejectForbiddenAgent(`agent_returned_forbidden_field:${key}`);
            }
          }
          producedOutput = clonePlainSafe(inspected.values);
        }
      } else {
        const toolResult = workerResult as Awaited<ReturnType<ToolExecutionBrokerPort["execute"]>>;
        if (toolResult.status === "approval_required") {
          const toolBinding = this.resolveStepActionBindingInput(
            plan.definition,
            plan.step,
            fresh,
            input,
            plan.step.id
          );
          if (currentRec) {
            nextStepRecords[plan.stepIdx] = {
              ...currentRec,
              state: "entered",
              sideEffectStatus: "none",
              startedAt: undefined,
            };
          }
          const waitDeadlineAt = computeWaitDeadlineIso(finishNowMs, fresh.timeoutAt, plan.definition, plan.step);
          const waiting = await this.persistTransition(
            fresh,
            "waiting_approval",
            {
              waitType: "approval",
              waitReason: toolResult.reasonCode ?? "approval_required",
              waitDeadlineAt,
              stepDeadlineAt: undefined,
              stepExecutions: nextStepRecords,
              pendingApprovalMetadata: {
                tenantId: fresh.tenantId,
                executionId: fresh.id,
                workflowId: plan.definition.id,
                workflowVersion: plan.definition.version,
                definitionDigest: plan.definition.definitionDigest,
                stepId: plan.step.id,
                ...(toolBinding.toolId ? { toolId: toolBinding.toolId } : {}),
                ...(toolBinding.resourceId ? { resourceId: toolBinding.resourceId } : {}),
                payloadDigest: toolBinding.payloadDigest,
                actionDigest: toolBinding.actionDigest,
                requiresHumanApproval: true,
                requestedAt: finishNowIso,
              },
            },
            "broker_requested_approval"
          );
          return deepFreezeValue(waiting);
        }

        if (toolResult.status === "denied" || toolResult.status === "failed") {
          if (currentRec) {
            nextStepRecords[plan.stepIdx] = {
              ...currentRec,
              state: "failed",
              sideEffectStatus: currentRec.sideEffectRequired ? "failed" : "none",
              completedAt: finishNowIso,
            };
            await this.persistTransition(
              fresh,
              "running",
              { stepExecutions: nextStepRecords },
              "step_execution_started"
            );
          }
          throw new WorkflowEngineError(
            "validation_failed",
            toolResult.reasonCode ?? `tool_${toolResult.status}`
          );
        }

        if (toolResult.mode === "mock") {
          mockNotices.push({
            isMock: true,
            adapterId: plan.bindingInput.toolId ?? plan.step.targetRef ?? plan.step.id,
            notice: "Mock tool result returned; no live external side effect occurred.",
          });
        }
        producedOutput = toolResult.output !== undefined ? clonePlainSafe(toolResult.output) : producedOutput;
      }

      if (currentRec) {
        nextStepRecords[plan.stepIdx] = {
          ...currentRec,
          state: "completed",
          sideEffectStatus: currentRec.sideEffectRequired ? "completed" : "none",
          requiresCompensation: plan.step.compensationHook?.reversible === true,
          completedAt: finishNowIso,
          completionSequence: getNextCompletionSequence(nextStepRecords),
        };
      }

      const completedStep = await this.completeStepTransitionLocked(
        fresh,
        plan.definition,
        plan.step,
        input,
        producedOutput,
        mockNotices,
        nextStepRecords,
        finishNowMs,
        plan.kind === "tool"
      );
      return deepFreezeValue(completedStep);
    });
  }

  private async completeStepTransitionLocked(
    current: WorkflowExecutionRecord,
    definition: ValidatedWorkflowDefinition<unknown>,
    step: WorkflowStepSpec,
    input: AdvanceStepInput,
    producedOutput: unknown,
    mockNotices: readonly WorkflowMockNotice[],
    stepRecords: WorkflowStepExecutionRecord[],
    nowMs: number,
    clearApprovedBinding: boolean
  ): Promise<WorkflowExecutionRecord> {
    const outbound = definition.transitions.filter((tr) => tr.from === step.id);
    if (outbound.length === 0) {
      throw new WorkflowEngineError("invalid_transition_target", `no_outbound_transition:${step.id}`);
    }

    let chosen = outbound[0]!;
    if (input.nextStepId !== undefined) {
      const matched = outbound.find(
        (tr) =>
          tr.to === input.nextStepId &&
          (tr.condition === undefined || tr.condition === input.conditionResult)
      );
      if (!matched) {
        throw new WorkflowEngineError(
          "invalid_transition_target",
          `illegal_step_edge:${step.id}_to_${input.nextStepId}`
        );
      }
      chosen = matched;
    } else if (input.conditionResult !== undefined) {
      const condMatch = outbound.find((tr) => tr.condition === input.conditionResult);
      if (!condMatch) {
        throw new WorkflowEngineError(
          "invalid_transition_target",
          `no_matching_condition:${input.conditionResult}`
        );
      }
      chosen = condMatch;
    } else if (outbound.length > 1) {
      const unconditional = outbound.find((tr) => tr.condition === undefined);
      if (!unconditional) {
        throw new WorkflowEngineError("invalid_transition_target", "ambiguous_conditional_transition");
      }
      chosen = unconditional;
    }

    const nextStepDef = definition.steps.find((s) => s.id === chosen.to);
    if (!nextStepDef) {
      throw new WorkflowEngineError("invalid_transition_target", chosen.to);
    }

    const nowIso = new Date(nowMs).toISOString();

    if (nextStepDef.type === "end") {
      const validatedOutput = validatePayloadAgainstWorkflowSchema(
        producedOutput ?? current.output ?? {},
        definition.outputSchema
      );
      const endRecord: WorkflowStepExecutionRecord = {
        ...this.buildEnteredStepExecution(stepRecords, nextStepDef, current.id, nowIso),
        state: "completed",
        sideEffectStatus: "none",
        requiresCompensation: false,
        completedAt: nowIso,
        completionSequence: getNextCompletionSequence(stepRecords),
      };
      stepRecords.push(endRecord);

      return this.persistTransition(
        current,
        "completed",
        {
          currentStep: nextStepDef.id,
          output: validatedOutput,
          completedAt: nowIso,
          stepExecutions: stepRecords,
          stepDeadlineAt: undefined,
          waitDeadlineAt: undefined,
          approvedActionBinding: undefined,
          ...(mockNotices.length > 0 ? { mockNotices } : {}),
        },
        `transitioned_to_end:${nextStepDef.id}`
      );
    }

    const nextEntered = this.buildEnteredStepExecution(stepRecords, nextStepDef, current.id, nowIso);
    stepRecords.push(nextEntered);
    const nextStepDeadlineAt = computeStepDeadlineIso(nowMs, current.timeoutAt, definition, nextStepDef);

    return this.persistTransition(
      current,
      "running",
      {
        currentStep: nextStepDef.id,
        stepExecutions: stepRecords,
        stepDeadlineAt: nextStepDeadlineAt,
        waitDeadlineAt: undefined,
        ...(clearApprovedBinding ? { approvedActionBinding: undefined } : {}),
        ...(producedOutput !== undefined ? { output: producedOutput } : {}),
        ...(mockNotices.length > 0 ? { mockNotices } : {}),
      },
      `step_transition:${step.id}_to_${nextStepDef.id}`,
      undefined,
      true
    );
  }

  /**
   * Transitions a `"running"` execution into an explicit waiting state
   * (`"waiting_approval"` or `"waiting_external"`).
   */
  async enterWaitingState(
    tenantId: string,
    executionId: string,
    input: {
      readonly waitType: "approval" | "external";
      readonly reason: string;
      readonly waitToken?: string;
      readonly actionDigest?: string;
      readonly toolId?: string;
      readonly resourceId?: string;
    }
  ): Promise<WorkflowExecutionRecord> {
    return this.withExecutionLock(tenantId, executionId, async () => {
      const current = await this.loadExecution(tenantId, executionId);
      const { expiredReason, definition } = this.getDefinitionAndExpiredReason(current);
      if (expiredReason) {
        await this.persistTransition(
          current,
          "expired",
          { stepDeadlineAt: undefined, waitDeadlineAt: undefined },
          `${expiredReason}_before_wait`
        );
        throw new WorkflowEngineError("execution_timeout", expiredReason);
      }

      const step = definition.steps.find((s) => s.id === current.currentStep);
      if (!step) {
        throw new WorkflowEngineError("validation_failed", `unknown_current_step:${current.currentStep}`);
      }

      const nowMs = this.nowMsProvider();
      const nowIso = new Date(nowMs).toISOString();
      const waitDeadlineAt = computeWaitDeadlineIso(nowMs, current.timeoutAt, definition, step);

      if (input.waitType === "approval") {
        const bindingInput = this.resolveStepActionBindingInput(
          definition,
          step,
          current,
          {
            toolId: input.toolId,
            resourceId: input.resourceId,
            actionDigest: input.actionDigest,
          },
          step.id
        );
        const waiting = await this.persistTransition(
          current,
          "waiting_approval",
          {
            waitType: "approval",
            waitReason: sanitizeMessageText(input.reason),
            waitDeadlineAt,
            stepDeadlineAt: undefined,
            pendingApprovalMetadata: {
              tenantId: current.tenantId,
              executionId: current.id,
              workflowId: definition.id,
              workflowVersion: definition.version,
              definitionDigest: definition.definitionDigest,
              stepId: step.id,
              ...(bindingInput.toolId ? { toolId: bindingInput.toolId } : {}),
              ...(bindingInput.resourceId ? { resourceId: bindingInput.resourceId } : {}),
              payloadDigest: bindingInput.payloadDigest,
              actionDigest: bindingInput.actionDigest,
              requiresHumanApproval: true,
              requestedAt: nowIso,
            },
          },
          "entered_waiting_approval"
        );
        return deepFreezeValue(waiting);
      }

      const token =
        input.waitToken && isValidCanonicalId(input.waitToken) ? input.waitToken : this.idGenerator();
      const waiting = await this.persistTransition(
        current,
        "waiting_external",
        {
          waitType: "external",
          waitToken: token,
          waitReason: sanitizeMessageText(input.reason),
          waitDeadlineAt,
          stepDeadlineAt: undefined,
        },
        "entered_waiting_external"
      );
      return deepFreezeValue(waiting);
    });
  }

  /**
   * Resumes a `"waiting_external"` execution idempotently upon receiving a valid continuation event.
   * Duplicate deliveries with identical event ID & payload return existing state without extra transition.
   */
  async resumeFromWait(
    tenantId: string,
    executionId: string,
    event: ResumeWaitEvent
  ): Promise<ResumeWorkflowResult> {
    if (!isValidCanonicalId(tenantId) || !isValidCanonicalId(executionId)) {
      throw new WorkflowEngineError("execution_not_found", "invalid_tenant_or_execution_id");
    }
    const eventInspect = inspectPlainRecord(event);
    if (!eventInspect.ok || !isValidCanonicalId(eventInspect.values.eventId)) {
      throw new WorkflowEngineError("invalid_resume_event", "invalid_event_id");
    }
    const eventId = eventInspect.values.eventId as string;
    const safePayload =
      event.payload !== undefined ? (clonePlainSafe(event.payload) as Readonly<Record<string, unknown>>) : {};
    const eventDigest = computeSha256Hex(
      canonicalJsonStringify({
        eventId,
        waitToken: event.waitToken ?? null,
        payload: safePayload,
      })
    );

    return this.withExecutionLock(tenantId, executionId, async () => {
      const current = await this.loadExecution(tenantId, executionId);
      const opId = `workflow.event:${executionId}`;
      const existingEvent = await this.idempotencyStore.lookup(tenantId, opId, eventId);
      if (existingEvent) {
        if (existingEvent.inputDigest !== eventDigest) {
          throw new WorkflowEngineError("idempotency_conflict", `conflicting_event_payload:${eventId}`);
        }
        if (existingEvent.status === "completed") {
          return {
            execution: deepFreezeValue(clonePlainSafe(current) as WorkflowExecutionRecord),
            duplicateEvent: true,
          };
        }
      }

      if (WORKFLOW_TERMINAL_STATES.has(current.status)) {
        throw new WorkflowEngineError("illegal_state_transition", `cannot_resume_terminal_${current.status}`);
      }
      const { expiredReason, definition } = this.getDefinitionAndExpiredReason(current);
      if (expiredReason) {
        const nextSteps = this.markActiveStepState(
          current.stepExecutions,
          current.currentStep,
          "timed_out",
          this.nowIso()
        );
        await this.persistTransition(
          current,
          "expired",
          { stepExecutions: nextSteps, stepDeadlineAt: undefined, waitDeadlineAt: undefined },
          expiredReason
        );
        throw new WorkflowEngineError("execution_timeout", expiredReason);
      }
      if (current.status !== "waiting_external") {
        throw new WorkflowEngineError("illegal_state_transition", `expected_waiting_external_got_${current.status}`);
      }
      if (current.waitToken && event.waitToken !== current.waitToken) {
        throw new WorkflowEngineError("invalid_resume_event", "wait_token_mismatch");
      }

      const reservation = {
        tenantId,
        operationId: opId,
        key: eventId,
        inputDigest: eventDigest,
      };
      const reserveRes = await this.idempotencyStore.reserve(reservation);
      if (reserveRes === "conflict") {
        throw new WorkflowEngineError("idempotency_conflict", `conflicting_event_payload:${eventId}`);
      }

      const step = definition.steps.find((s) => s.id === current.currentStep);
      const nextStepDeadlineAt = step
        ? computeStepDeadlineIso(this.nowMsProvider(), current.timeoutAt, definition, step)
        : undefined;
      const nextConsumed = [...(current.consumedEventIds ?? []), eventId];
      const resumed = await this.persistTransition(
        current,
        "running",
        {
          waitType: undefined,
          waitToken: undefined,
          waitReason: undefined,
          waitDeadlineAt: undefined,
          stepDeadlineAt: nextStepDeadlineAt,
          consumedEventIds: nextConsumed,
          ...(event.payload !== undefined ? { output: safePayload } : {}),
        },
        "resumed_from_external_wait",
        eventId
      );
      await this.idempotencyStore.complete(reservation, resumed.id);
      return {
        execution: deepFreezeValue(resumed),
        duplicateEvent: false,
      };
    });
  }

  /**
   * Resumes a `"waiting_approval"` execution strictly fail-closed via mandatory `WorkflowApprovalVerifierPort`,
   * enforcing bound tenant, execution, approvalId, stepId, actionDigest, decision match, non-expiry,
   * and zero state/idempotency mutation upon verification failure.
   */
  async resumeAfterApproval(
    tenantId: string,
    executionId: string,
    approvalId: string,
    approved: boolean,
    approvalProof?: unknown
  ): Promise<WorkflowExecutionRecord> {
    if (!isValidCanonicalId(tenantId) || !isValidCanonicalId(executionId) || !isValidCanonicalId(approvalId)) {
      throw new WorkflowEngineError("validation_failed", "invalid_approval_resume_identifiers");
    }
    if (typeof approved !== "boolean") {
      throw new WorkflowEngineError("invalid_resume_event", "invalid_approval_decision");
    }
    const decisionDigest = computeSha256Hex(
      canonicalJsonStringify({ approvalId, approved })
    );

    return this.withExecutionLock(tenantId, executionId, async () => {
      const current = await this.loadExecution(tenantId, executionId);
      const opId = `workflow.approval:${executionId}`;
      const existing = await this.idempotencyStore.lookup(tenantId, opId, approvalId);
      if (existing) {
        if (existing.inputDigest !== decisionDigest) {
          throw new WorkflowEngineError("idempotency_conflict", `conflicting_approval_decision:${approvalId}`);
        }
        if (existing.status === "completed") {
          return deepFreezeValue(clonePlainSafe(current) as WorkflowExecutionRecord);
        }
      }

      if (WORKFLOW_TERMINAL_STATES.has(current.status)) {
        throw new WorkflowEngineError("illegal_state_transition", `cannot_resume_terminal_${current.status}`);
      }
      const { expiredReason, definition } = this.getDefinitionAndExpiredReason(current);
      if (expiredReason) {
        const nextSteps = this.markActiveStepState(
          current.stepExecutions,
          current.currentStep,
          "timed_out",
          this.nowIso()
        );
        await this.persistTransition(
          current,
          "expired",
          { stepExecutions: nextSteps, stepDeadlineAt: undefined, waitDeadlineAt: undefined },
          expiredReason
        );
        throw new WorkflowEngineError("execution_timeout", expiredReason);
      }
      if (current.status !== "waiting_approval") {
        throw new WorkflowEngineError("illegal_state_transition", `expected_waiting_approval_got_${current.status}`);
      }

      const pending = current.pendingApprovalMetadata;
      if (
        !pending ||
        pending.tenantId !== tenantId ||
        pending.executionId !== executionId ||
        pending.workflowId !== current.workflowId ||
        pending.stepId !== current.currentStep ||
        !pending.actionDigest
      ) {
        throw new WorkflowEngineError("approval_not_verified", "invalid_pending_approval_metadata");
      }

      if (!this.approvalVerifier) {
        throw new WorkflowEngineError("approval_not_verified", "approval_verifier_not_configured");
      }

      let rawVerification: WorkflowApprovalVerificationResult;
      try {
        rawVerification = await this.approvalVerifier.verifyDecision({
          tenantId,
          executionId,
          approvalId,
          approved,
          expectedActionDigest: pending.actionDigest,
          approvalProof,
        });
      } catch (err) {
        if (err instanceof WorkflowEngineError) {
          throw new WorkflowEngineError("approval_not_verified", err.reason);
        }
        throw new WorkflowEngineError(
          "approval_not_verified",
          err instanceof Error ? sanitizeMessageText(err.message) : "approval_verifier_error"
        );
      }

      const verifiedInspect = inspectPlainRecord(rawVerification);
      if (!verifiedInspect.ok) {
        throw new WorkflowEngineError("approval_not_verified", "invalid_verification_response");
      }
      const verification = rawVerification;
      if (verification.valid !== true) {
        throw new WorkflowEngineError(
          "approval_not_verified",
          verification.reason ? sanitizeMessageText(verification.reason) : "approval_verification_failed"
        );
      }

      if (verification.tenantId !== tenantId) {
        throw new WorkflowEngineError("approval_not_verified", "approval_tenant_mismatch");
      }
      if (verification.executionId !== executionId) {
        throw new WorkflowEngineError("approval_not_verified", "approval_execution_mismatch");
      }
      if (verification.approvalId !== approvalId) {
        throw new WorkflowEngineError("approval_not_verified", "approval_id_mismatch");
      }
      if (verification.stepId !== pending.stepId) {
        throw new WorkflowEngineError("approval_not_verified", "approval_step_mismatch");
      }
      if (verification.actionDigest !== pending.actionDigest) {
        throw new WorkflowEngineError("approval_not_verified", "approval_action_digest_mismatch");
      }

      if (verification.approved === undefined && verification.status === undefined) {
        throw new WorkflowEngineError("approval_not_verified", "missing_verified_decision");
      }
      if (verification.approved !== undefined && verification.approved !== approved) {
        throw new WorkflowEngineError("approval_not_verified", "approval_decision_mismatch");
      }
      if (verification.status !== undefined) {
        if (!VALID_APPROVAL_DECISION_STATUSES.has(verification.status)) {
          throw new WorkflowEngineError("approval_not_verified", "invalid_approval_status");
        }
        const expectedStatus = approved ? "approved" : "rejected";
        if (verification.status !== expectedStatus) {
          throw new WorkflowEngineError("approval_not_verified", `approval_status_${verification.status}`);
        }
      }

      const nowMs = this.nowMsProvider();
      const nowIso = new Date(nowMs).toISOString();
      if (verification.expiresAt !== undefined) {
        const expMs = Date.parse(verification.expiresAt);
        if (!Number.isFinite(expMs) || nowMs >= expMs) {
          throw new WorkflowEngineError("approval_not_verified", "approval_expired");
        }
      }

      const approverId = validateOptionalBindingString(verification.approverId, "approver_id");

      const reservation = {
        tenantId,
        operationId: opId,
        key: approvalId,
        inputDigest: decisionDigest,
      };
      const reserveRes = await this.idempotencyStore.reserve(reservation);
      if (reserveRes === "conflict") {
        throw new WorkflowEngineError("idempotency_conflict", `conflicting_approval_decision:${approvalId}`);
      }

      const step = definition.steps.find((s) => s.id === current.currentStep);
      const nextStepDeadlineAt =
        approved && step
          ? computeStepDeadlineIso(nowMs, current.timeoutAt, definition, step)
          : undefined;
      const nextSteps = approved
        ? current.stepExecutions
        : this.markActiveStepState(current.stepExecutions, current.currentStep, "failed", nowIso);

      const approvedBinding: WorkflowApprovedActionBinding | undefined = approved
        ? {
            approvalId,
            tenantId,
            executionId,
            workflowId: pending.workflowId,
            workflowVersion: pending.workflowVersion,
            stepId: pending.stepId,
            ...(pending.toolId ? { toolId: pending.toolId } : {}),
            ...(pending.resourceId ? { resourceId: pending.resourceId } : {}),
            payloadDigest: pending.payloadDigest,
            actionDigest: pending.actionDigest,
            ...(approverId ? { approverId } : {}),
            ...(verification.expiresAt ? { expiresAt: verification.expiresAt } : {}),
            approvedAt: nowIso,
          }
        : undefined;

      const targetStatus: WorkflowStatus = approved ? "running" : "rejected";
      const nextConsumed = [...(current.consumedEventIds ?? []), approvalId];
      const next = await this.persistTransition(
        current,
        targetStatus,
        {
          waitType: undefined,
          waitReason: undefined,
          waitDeadlineAt: undefined,
          stepDeadlineAt: nextStepDeadlineAt,
          pendingApprovalMetadata: undefined,
          approvedActionBinding: approvedBinding,
          stepExecutions: nextSteps,
          consumedEventIds: nextConsumed,
        },
        approved ? "approval_granted_resumed" : "approval_rejected",
        approvalId
      );
      await this.idempotencyStore.complete(reservation, next.id);
      return deepFreezeValue(next);
    });
  }

  /**
   * Records a step failure on a `"running"` execution, scheduling a bounded exponential-backoff
   * retry (`"retry_scheduled"`) only for eligible transient errors on idempotent/reconcilable steps,
   * or transitioning cleanly to `"failed"` / `"expired"` with sanitized metadata.
   */
  async recordStepFailure(
    tenantId: string,
    executionId: string,
    failure: StepFailureReport
  ): Promise<WorkflowExecutionRecord> {
    if (!isValidCanonicalId(failure.code, 128)) {
      throw new WorkflowEngineError("validation_failed", "invalid_failure_code");
    }

    return this.withExecutionLock(tenantId, executionId, async () => {
      const current = await this.loadExecution(tenantId, executionId);
      if (WORKFLOW_TERMINAL_STATES.has(current.status) || current.status !== "running") {
        throw new WorkflowEngineError("illegal_state_transition", `cannot_fail_from_${current.status}`);
      }
      const { expiredReason, definition } = this.getDefinitionAndExpiredReason(current);
      const nowMs = this.nowMsProvider();
      const nowIso = new Date(nowMs).toISOString();
      const sanitizedFailure = {
        code: failure.code,
        message: sanitizeMessageText(failure.message),
        stepId: current.currentStep,
        transient: failure.transient === true,
        occurredAt: nowIso,
      };

      if (expiredReason) {
        const timedSteps = this.markActiveStepState(
          current.stepExecutions,
          current.currentStep,
          "timed_out",
          nowIso
        );
        const exp = await this.persistTransition(
          current,
          "expired",
          {
            sanitizedFailure,
            stepExecutions: timedSteps,
            stepDeadlineAt: undefined,
            waitDeadlineAt: undefined,
          },
          expiredReason
        );
        return deepFreezeValue(exp);
      }

      const failedSteps = this.markActiveStepState(
        current.stepExecutions,
        current.currentStep,
        "failed",
        nowIso
      );
      const currentStepDef = definition.steps.find((s) => s.id === current.currentStep);
      const attempt = current.attemptCount ?? 1;
      const maxAttempts = current.maxAttempts ?? definition.retryPolicy.maxAttempts;
      const retryableCodes = definition.retryPolicy.retryableErrorCodes;
      const codeAllowed =
        retryableCodes === undefined || retryableCodes.includes(failure.code);
      const stepAllowsRetry = currentStepDef ? isStepRetryEligibleForSideEffects(currentStepDef) : false;

      if (
        failure.transient === true &&
        codeAllowed &&
        stepAllowsRetry &&
        attempt < maxAttempts
      ) {
        const expFactor = Math.pow(definition.retryPolicy.backoffMultiplier, Math.max(0, attempt - 1));
        const baseDelay = Math.min(
          definition.retryPolicy.maxBackoffMs,
          Math.round(definition.retryPolicy.initialBackoffMs * expFactor)
        );
        const rawJitter = this.jitterProvider();
        const clampedJitter = Number.isFinite(rawJitter) ? Math.max(0, Math.min(1, rawJitter)) : 0;
        const delayMs = Math.min(
          definition.retryPolicy.maxBackoffMs,
          Math.round(baseDelay + baseDelay * definition.retryPolicy.jitterRatio * clampedJitter)
        );
        const nextRetryAtMs = nowMs + delayMs;
        const timeoutMs = current.timeoutAt ? Date.parse(current.timeoutAt) : Number.POSITIVE_INFINITY;
        if (nextRetryAtMs < timeoutMs) {
          const scheduled = await this.persistTransition(
            current,
            "retry_scheduled",
            {
              nextRetryAt: new Date(nextRetryAtMs).toISOString(),
              lastRetryDelayMs: delayMs,
              sanitizedFailure,
              stepExecutions: failedSteps,
              stepDeadlineAt: undefined,
            },
            "transient_failure_retry_scheduled"
          );
          return deepFreezeValue(scheduled);
        }
      }

      const failReason = !failure.transient
        ? "permanent_failure"
        : !stepAllowsRetry
          ? "non_idempotent_retry_forbidden"
          : attempt >= maxAttempts
            ? "retry_attempts_exhausted"
            : "retry_window_exceeded";

      const failed = await this.persistTransition(
        current,
        "failed",
        {
          sanitizedFailure,
          stepExecutions: failedSteps,
          stepDeadlineAt: undefined,
        },
        failReason
      );
      return deepFreezeValue(failed);
    });
  }

  async resumeRetry(tenantId: string, executionId: string): Promise<WorkflowExecutionRecord> {
    return this.withExecutionLock(tenantId, executionId, async () => {
      const current = await this.loadExecution(tenantId, executionId);
      if (WORKFLOW_TERMINAL_STATES.has(current.status) || current.status !== "retry_scheduled") {
        throw new WorkflowEngineError("illegal_state_transition", `cannot_resume_retry_from_${current.status}`);
      }
      const { expiredReason, definition } = this.getDefinitionAndExpiredReason(current);
      const nowMs = this.nowMsProvider();
      const nowIso = new Date(nowMs).toISOString();
      if (expiredReason) {
        const timedSteps = this.markActiveStepState(
          current.stepExecutions,
          current.currentStep,
          "timed_out",
          nowIso
        );
        await this.persistTransition(
          current,
          "expired",
          { stepExecutions: timedSteps, stepDeadlineAt: undefined, waitDeadlineAt: undefined },
          expiredReason
        );
        throw new WorkflowEngineError("execution_timeout", expiredReason);
      }
      const retryMs = current.nextRetryAt ? Date.parse(current.nextRetryAt) : 0;
      if (Number.isFinite(retryMs) && nowMs < retryMs) {
        throw new WorkflowEngineError("retry_not_eligible", "retry_backoff_not_elapsed");
      }
      const step = definition.steps.find((s) => s.id === current.currentStep);
      const nextAttempt = (current.attemptCount ?? 1) + 1;
      const stepDeadlineAt = step
        ? computeStepDeadlineIso(nowMs, current.timeoutAt, definition, step)
        : undefined;
      const updatedRecords = [...(current.stepExecutions ?? [])];
      if (step) {
        const { records } = this.ensureCurrentStepExecution(
          updatedRecords,
          step,
          current.id,
          nextAttempt,
          nowIso,
          true
        );
        updatedRecords.splice(0, updatedRecords.length, ...records);
      }
      const next = await this.persistTransition(
        current,
        "running",
        {
          attemptCount: nextAttempt,
          nextRetryAt: undefined,
          stepDeadlineAt,
          stepExecutions: updatedRecords,
        },
        "retry_attempt_started"
      );
      return deepFreezeValue(next);
    });
  }

  async enforceTimeout(tenantId: string, executionId: string): Promise<WorkflowExecutionRecord> {
    return this.withExecutionLock(tenantId, executionId, async () => {
      const current = await this.loadExecution(tenantId, executionId);
      if (WORKFLOW_TERMINAL_STATES.has(current.status)) {
        throw new WorkflowEngineError("illegal_state_transition", `cannot_expire_terminal_${current.status}`);
      }
      const { expiredReason } = this.getDefinitionAndExpiredReason(current);
      if (!expiredReason) {
        throw new WorkflowEngineError("validation_failed", "timeout_deadline_not_reached");
      }
      const nextSteps = this.markActiveStepState(
        current.stepExecutions,
        current.currentStep,
        "timed_out",
        this.nowIso()
      );
      const next = await this.persistTransition(
        current,
        "expired",
        {
          stepExecutions: nextSteps,
          stepDeadlineAt: undefined,
          waitDeadlineAt: undefined,
        },
        expiredReason
      );
      this.abortActiveExecution(tenantId, executionId);
      return deepFreezeValue(next);
    });
  }

  async completeExecution(
    tenantId: string,
    executionId: string,
    output: unknown
  ): Promise<WorkflowExecutionRecord> {
    return this.withExecutionLock(tenantId, executionId, async () => {
      const current = await this.loadExecution(tenantId, executionId);
      if (current.status !== "running") {
        throw new WorkflowEngineError("illegal_state_transition", `cannot_complete_from_${current.status}`);
      }
      const { expiredReason, definition } = this.getDefinitionAndExpiredReason(current);
      const nowIso = this.nowIso();
      if (expiredReason) {
        const nextSteps = this.markActiveStepState(
          current.stepExecutions,
          current.currentStep,
          "timed_out",
          nowIso
        );
        await this.persistTransition(
          current,
          "expired",
          { stepExecutions: nextSteps, stepDeadlineAt: undefined, waitDeadlineAt: undefined },
          expiredReason
        );
        throw new WorkflowEngineError("execution_timeout", expiredReason);
      }
      const validatedOutput = validatePayloadAgainstWorkflowSchema(output, definition.outputSchema);
      const completed = await this.persistTransition(
        current,
        "completed",
        {
          output: validatedOutput,
          completedAt: nowIso,
          stepDeadlineAt: undefined,
          waitDeadlineAt: undefined,
          approvedActionBinding: undefined,
        },
        "execution_completed"
      );
      return deepFreezeValue(completed);
    });
  }

  async cancel(tenantId: string, executionId: string, reason: string): Promise<WorkflowExecution> {
    if (!isValidCanonicalId(tenantId) || !isValidCanonicalId(executionId)) {
      throw new WorkflowEngineError("execution_not_found", "invalid_tenant_or_execution_id");
    }
    const cleanReason = sanitizeMessageText(reason || "cancelled_by_caller");

    return this.withExecutionLock(tenantId, executionId, async () => {
      const current = await this.loadExecution(tenantId, executionId);
      if (current.status === "cancelled") {
        this.abortActiveExecution(tenantId, executionId);
        return deepFreezeValue(current);
      }
      if (WORKFLOW_TERMINAL_STATES.has(current.status)) {
        throw new WorkflowEngineError("illegal_state_transition", `cannot_cancel_terminal_${current.status}`);
      }
      const { definition } = this.getDefinitionAndExpiredReason(current);
      const isWaiting =
        current.status === "waiting_approval" || current.status === "waiting_external";
      const isRunningOrRetry =
        current.status === "running" || current.status === "retry_scheduled";
      if (isWaiting && !definition.cancellationPolicy.allowCancelWhenWaiting) {
        throw new WorkflowEngineError("cancellation_forbidden", "cannot_cancel_while_waiting");
      }
      if (isRunningOrRetry && !definition.cancellationPolicy.allowCancelWhenRunning) {
        throw new WorkflowEngineError("cancellation_forbidden", "cannot_cancel_while_running");
      }

      const nowIso = this.nowIso();
      const updatedStepExecutions = this.markActiveStepState(
        current.stepExecutions,
        current.currentStep,
        "cancelled",
        nowIso
      );

      // Compute reverse-order declarative compensation strictly for completed reversible side effects.
      const completedReversible = updatedStepExecutions
        .filter(
          (rec) =>
            rec.state === "completed" &&
            rec.sideEffectStatus === "completed" &&
            rec.requiresCompensation === true &&
            typeof rec.compensationStepRef === "string" &&
            rec.compensationStepRef.trim().length > 0
        )
        .sort((a, b) => {
          const seqDiff = (b.completionSequence ?? 0) - (a.completionSequence ?? 0);
          if (seqDiff !== 0) return seqDiff;
          return b.visitIndex - a.visitIndex;
        });

      const compensationPlan: WorkflowCompensationEntry[] = completedReversible.map((rec, idx) => ({
        tenantId: current.tenantId,
        executionId: current.id,
        stepId: rec.stepId,
        visitIndex: rec.visitIndex,
        compensationStepRef: rec.compensationStepRef!,
        reversible: true,
        order: idx + 1,
        status: "pending_hook",
      }));

      const cancelled = await this.persistTransition(
        current,
        "cancelled",
        {
          cancellationReason: cleanReason,
          waitType: undefined,
          waitToken: undefined,
          waitReason: undefined,
          waitDeadlineAt: undefined,
          stepDeadlineAt: undefined,
          pendingApprovalMetadata: undefined,
          approvedActionBinding: undefined,
          stepExecutions: updatedStepExecutions,
          ...(compensationPlan.length > 0 ? { compensationPlan } : {}),
        },
        `cancelled:${cleanReason}`
      );
      this.abortActiveExecution(tenantId, executionId);
      return deepFreezeValue(cancelled);
    });
  }
}
