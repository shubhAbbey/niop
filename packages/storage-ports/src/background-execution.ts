import crypto from "node:crypto";
import type {
  AuditEvent,
  AuditSinkPort,
  AuthorizationDecision,
  AuthorizationServicePort,
  Identifier,
  IsoTimestamp,
  TenantContext,
} from "@niop/core-contracts";
import {
  createEphemeralBackgroundCapabilities,
  type BackgroundExecutionCapabilities,
} from "./capabilities.js";
import { InMemoryManagedIdempotencyStore } from "./in-memory-idempotency.js";
import type { IdempotencyStore } from "./repository-ports.js";
import {
  isSealedTenantAuthority,
  resolveAuthoritativeTenantScope,
  revalidateSealedScopeAsync,
} from "./authority-internals.js";
import type {
  TrustedTenantScope,
  TrustedTenantScopeAuthority,
} from "./storage-contracts.js";
import {
  StorageError,
  clonePlainStorageValue,
  computeCanonicalStorageDigest,
  deepFreezeStorageValue,
  sanitizeStorageFailureMessage,
} from "./storage-errors.js";

export type BackgroundTaskStatus =
  | "pending"
  | "running"
  | "completed"
  | "failed"
  | "cancelled";

export interface BackgroundTaskRetryPolicy {
  readonly maxAttempts: number;
  readonly retryableErrorCodes?: readonly string[];
}

export interface BackgroundTaskSubmission {
  readonly taskType: string;
  readonly payload: unknown;
  readonly correlationId?: Identifier;
  readonly causationId?: Identifier;
  readonly idempotencyKey?: string;
  readonly resourceId?: Identifier;
  readonly maxAttempts?: number;
  readonly workflowExecutionId?: Identifier;
  readonly workflowStepId?: string;
  readonly metadata?: Readonly<Record<string, string | number | boolean>>;
}

export interface BackgroundTaskRecord {
  readonly taskId: Identifier;
  readonly tenantId: Identifier;
  readonly taskType: string;
  readonly submittedByActorId: Identifier;
  readonly correlationId: Identifier;
  readonly causationId?: Identifier;
  readonly resourceId?: Identifier;
  readonly idempotencyKey?: string;
  readonly inputDigest: string;
  readonly status: BackgroundTaskStatus;
  readonly attemptCount: number;
  readonly maxAttempts: number;
  readonly workflowExecutionId?: Identifier;
  readonly workflowStepId?: string;
  readonly output?: unknown;
  readonly failureCode?: string;
  readonly failureReason?: string;
  readonly cancellationReason?: string;
  readonly createdAt: IsoTimestamp;
  readonly startedAt?: IsoTimestamp;
  readonly completedAt?: IsoTimestamp;
  readonly updatedAt: IsoTimestamp;
  readonly metadata?: Readonly<Record<string, string | number | boolean>>;
}

export interface BackgroundTaskExecutionContext {
  readonly taskId: Identifier;
  readonly tenantContext: TenantContext;
  readonly taskType: string;
  readonly payload: unknown;
  readonly correlationId: Identifier;
  readonly causationId?: Identifier;
  readonly resourceId?: Identifier;
  readonly workflowExecutionId?: Identifier;
  readonly workflowStepId?: string;
  readonly attempt: number;
  readonly signal: AbortSignal;
}

export type BackgroundTaskHandler = (
  ctx: BackgroundTaskExecutionContext
) => Promise<unknown> | unknown;

export interface TaskExecutionAuthRequest {
  readonly tenantContext: TenantContext;
  readonly taskId: Identifier;
  readonly taskType: string;
  readonly submittedByActorId: Identifier;
  readonly resourceId?: Identifier;
  readonly correlationId: Identifier;
  readonly causationId?: Identifier;
  readonly workflowExecutionId?: Identifier;
}

export type TaskExecutionAuthorizer = (
  request: TaskExecutionAuthRequest
) => Promise<AuthorizationDecision> | AuthorizationDecision;

export interface BackgroundTaskExecutorPort {
  readonly capabilities: BackgroundExecutionCapabilities;
  submit(scope: TrustedTenantScope, submission: BackgroundTaskSubmission): Promise<BackgroundTaskRecord>;
  getTask(scope: TrustedTenantScope, taskId: Identifier): Promise<BackgroundTaskRecord | undefined>;
  listTasks(
    scope: TrustedTenantScope,
    filter?: { readonly status?: BackgroundTaskStatus; readonly taskType?: string }
  ): Promise<readonly BackgroundTaskRecord[]>;
  cancel(scope: TrustedTenantScope, taskId: Identifier, reason: string): Promise<BackgroundTaskRecord>;
  shutdown(options?: { readonly abortRunning?: boolean }): Promise<void>;
}

export interface InMemoryBackgroundExecutorOptions {
  readonly acceptedAuthority: TrustedTenantScopeAuthority;
  readonly authorizeExecution?: TaskExecutionAuthorizer;
  readonly authorizationService?: AuthorizationServicePort;
  readonly idempotencyStore?: IdempotencyStore;
  readonly auditSink?: AuditSinkPort;
  readonly nowMsProvider?: () => number;
  readonly maxConcurrent?: number;
}

interface InternalTaskEntry {
  record: BackgroundTaskRecord;
  payload: unknown;
  readonly scope: TrustedTenantScope;
  readonly requiredPermission?: string;
  readonly controller: AbortController;
  readonly doneResolve: () => void;
  readonly donePromise: Promise<void>;
  startedExecution: boolean;
  settledIdempotency: boolean;
}

/**
 * Process-local ephemeral `BackgroundTaskExecutorPort` under ADR-008 Option A & ADR-009.
 *
 * Security & Shutdown State Machine:
 * - Closed pre-registered handler registry only (never executes caller-supplied code or functions).
 * - Requires genuine WeakMap-sealed `TrustedTenantScope` on submit, get, list, and cancel.
 * - Rejects raw credentials/secrets in payloads (`secret_payload_forbidden`) and sanitizes errors.
 * - Revalidates authorization at worker execution time (tasks never inherit authority statically).
 * - Deterministic shutdown state machine:
 *   - Once `shutdown()` begins, new submissions fail closed and no new queued task starts.
 *   - Queued `pending` tasks transition deterministically to `cancelled` (`worker_shutdown_cancelled`)
 *     and release any open idempotency reservation cleanly with `retryable: true`.
 *   - Running tasks with `abortRunning: false` drain their current attempt cleanly; if that attempt
 *     fails (even with a retryable error), no silent re-loop or `running` leak can occur—the task
 *     transitions deterministically to `failed` and preserves attempt/error/idempotency metadata.
 *   - Running tasks with `abortRunning: true` receive `AbortSignal`, transition to `cancelled`
 *     (`worker_shutdown_aborted`), release idempotency safely, and await handler unwind via `waitForIdle`.
 *   - Repeated or overlapping `shutdown()` calls share the active shutdown lifecycle cleanly.
 */
export class InMemoryBackgroundExecutor implements BackgroundTaskExecutorPort {
  readonly #capabilities: BackgroundExecutionCapabilities = createEphemeralBackgroundCapabilities();
  get capabilities(): BackgroundExecutionCapabilities {
    return this.#capabilities;
  }

  readonly #handlers = new Map<
    string,
    {
      readonly handler: BackgroundTaskHandler;
      readonly defaultMaxAttempts: number;
      readonly requiredPermission?: string;
      readonly retryableErrorCodes?: ReadonlySet<string>;
    }
  >();
  readonly #tasks = new Map<string, InternalTaskEntry>();
  readonly #queue: string[] = [];
  readonly #activeControllers = new Map<string, AbortController>();
  readonly #authorizeExecution?: TaskExecutionAuthorizer;
  readonly #authorizationService?: AuthorizationServicePort;
  readonly #idempotencyStore: IdempotencyStore;
  readonly #idempotencyIndex = new Map<string, string>();
  readonly #auditSink?: AuditSinkPort;
  readonly #acceptedAuthority: TrustedTenantScopeAuthority;
  readonly #nowMsProvider: () => number;
  readonly #maxConcurrent: number;

  #runningCount = 0;
  #shuttingDown = false;
  #abortRunningRequested = false;
  #disposed = false;
  #pumpScheduled = false;
  #shutdownPromise: Promise<void> | undefined;

  constructor(options: InMemoryBackgroundExecutorOptions) {
    if (!options || !isSealedTenantAuthority(options.acceptedAuthority)) {
      throw new StorageError(
        "invalid_tenant_context",
        "accepted_tenant_authority_required"
      );
    }
    if (!options.authorizeExecution && !options.authorizationService) {
      throw new StorageError(
        "unauthorized_access",
        "background_execution_authorizer_required"
      );
    }
    this.#authorizeExecution = options.authorizeExecution;
    this.#authorizationService = options.authorizationService;
    this.#idempotencyStore =
      options.idempotencyStore ?? new InMemoryManagedIdempotencyStore(options.nowMsProvider);
    this.#auditSink = options.auditSink;
    this.#acceptedAuthority = options.acceptedAuthority;
    this.#nowMsProvider = options.nowMsProvider ?? (() => Date.now());
    this.#maxConcurrent = Math.max(1, Math.trunc(options.maxConcurrent ?? 4));
  }

  get isShutdown(): boolean {
    return this.#disposed || this.#shuttingDown;
  }

  registerHandler(
    taskType: string,
    handler: BackgroundTaskHandler,
    options: {
      readonly defaultMaxAttempts?: number;
      readonly requiredPermission?: string;
      readonly retryableErrorCodes?: readonly string[];
    } = {}
  ): void {
    if (this.#disposed || this.#shuttingDown) {
      throw new StorageError("adapter_disposed", "executor_shutting_down");
    }
    if (typeof taskType !== "string" || !taskType.trim()) {
      throw new StorageError("validation_failed", "invalid_task_type");
    }
    if (typeof handler !== "function") {
      throw new StorageError("validation_failed", "invalid_task_handler");
    }
    const maxAttempts = Math.max(1, Math.min(5, Math.trunc(options.defaultMaxAttempts ?? 1)));
    this.#handlers.set(taskType, {
      handler,
      defaultMaxAttempts: maxAttempts,
      ...(options.requiredPermission !== undefined
        ? { requiredPermission: options.requiredPermission }
        : {}),
      ...(options.retryableErrorCodes !== undefined
        ? { retryableErrorCodes: new Set(options.retryableErrorCodes) }
        : {}),
    });
  }

  #nowIso(): IsoTimestamp {
    return new Date(this.#nowMsProvider()).toISOString();
  }

  async #auditBestEffort(event: Omit<AuditEvent, "id" | "occurredAt">): Promise<void> {
    if (!this.#auditSink) {
      return;
    }
    try {
      await this.#auditSink.record({
        id: `aud_bg_${crypto.randomUUID()}`,
        occurredAt: this.#nowIso(),
        ...event,
      });
    } catch {
      // Do not crash worker loop on best-effort audit sink failure
    }
  }

  #snapshotRecord(rec: BackgroundTaskRecord): BackgroundTaskRecord {
    return deepFreezeStorageValue(clonePlainStorageValue(rec));
  }

  #resolveScope(scope: TrustedTenantScope) {
    return resolveAuthoritativeTenantScope(scope, {
      acceptedAuthority: this.#acceptedAuthority,
    });
  }

  async submit(
    scope: TrustedTenantScope,
    submission: BackgroundTaskSubmission
  ): Promise<BackgroundTaskRecord> {
    if (this.#disposed || this.#shuttingDown) {
      throw new StorageError("adapter_disposed", "background_executor_shutting_down");
    }
    const resolved = this.#resolveScope(scope);
    const rawSub = clonePlainStorageValue(submission, { rejectSecrets: true });
    if (!rawSub || typeof rawSub !== "object") {
      throw new StorageError("validation_failed", "invalid_task_submission");
    }
    if (typeof rawSub.taskType !== "string" || !rawSub.taskType.trim()) {
      throw new StorageError("validation_failed", "invalid_task_type");
    }
    const handlerEntry = this.#handlers.get(rawSub.taskType);
    if (!handlerEntry) {
      throw new StorageError("task_handler_not_registered", `unknown_task_type:${rawSub.taskType}`);
    }
    const safePayload = clonePlainStorageValue(rawSub.payload ?? {}, { rejectSecrets: true });
    const inputDigest = computeCanonicalStorageDigest(safePayload);
    const correlationId =
      typeof rawSub.correlationId === "string" && rawSub.correlationId.trim()
        ? rawSub.correlationId
        : resolved.correlationId;

    const maxAttempts =
      rawSub.maxAttempts !== undefined
        ? Math.max(1, Math.min(5, Math.trunc(rawSub.maxAttempts)))
        : handlerEntry.defaultMaxAttempts;

    let reservedIdempotencyInput:
      | {
          readonly tenantId: string;
          readonly operationId: string;
          readonly key: string;
          readonly inputDigest: string;
        }
      | undefined;

    if (rawSub.idempotencyKey !== undefined) {
      if (typeof rawSub.idempotencyKey !== "string" || !rawSub.idempotencyKey.trim()) {
        throw new StorageError("validation_failed", "invalid_idempotency_key");
      }
      const idemReq = {
        tenantId: resolved.tenantId,
        operationId: `bg:${rawSub.taskType}`,
        key: rawSub.idempotencyKey,
        inputDigest,
      };
      const res = await this.#idempotencyStore.reserve(idemReq);
      if (this.#disposed || this.#shuttingDown) {
        if (res === "reserved") {
          await this.#idempotencyStore.fail(idemReq, "background_executor_shutting_down", true);
        }
        throw new StorageError("adapter_disposed", "background_executor_shutting_down");
      }
      if (res === "conflict") {
        throw new StorageError("idempotency_conflict", "background_task_idempotency_conflict");
      }
      if (res === "already_reserved" || res === "already_completed") {
        const existingTaskId = this.#idempotencyIndex.get(
          `${resolved.tenantId}\0${rawSub.taskType}\0${rawSub.idempotencyKey}`
        );
        if (existingTaskId) {
          const existingEntry = this.#tasks.get(`${resolved.tenantId}\0${existingTaskId}`);
          if (existingEntry) {
            return this.#snapshotRecord(existingEntry.record);
          }
        }
        throw new StorageError("idempotency_in_progress", "background_task_already_submitted");
      }
      reservedIdempotencyInput = idemReq;
    }

    const taskId = `bgtask_${crypto.randomUUID()}`;
    const now = this.#nowIso();
    let doneResolve!: () => void;
    const donePromise = new Promise<void>((res) => {
      doneResolve = res;
    });

    const record: BackgroundTaskRecord = deepFreezeStorageValue({
      taskId,
      tenantId: resolved.tenantId,
      taskType: rawSub.taskType,
      submittedByActorId: resolved.actorId,
      correlationId,
      ...(rawSub.causationId ? { causationId: rawSub.causationId } : {}),
      ...(rawSub.resourceId ? { resourceId: rawSub.resourceId } : {}),
      ...(rawSub.idempotencyKey ? { idempotencyKey: rawSub.idempotencyKey } : {}),
      inputDigest,
      status: "pending",
      attemptCount: 0,
      maxAttempts,
      ...(rawSub.workflowExecutionId ? { workflowExecutionId: rawSub.workflowExecutionId } : {}),
      ...(rawSub.workflowStepId ? { workflowStepId: rawSub.workflowStepId } : {}),
      createdAt: now,
      updatedAt: now,
      ...(rawSub.metadata ? { metadata: rawSub.metadata } : {}),
    });

    const key = `${resolved.tenantId}\0${taskId}`;
    this.#tasks.set(key, {
      record,
      payload: safePayload,
      scope,
      requiredPermission: handlerEntry.requiredPermission,
      controller: new AbortController(),
      doneResolve,
      donePromise,
      startedExecution: false,
      settledIdempotency: reservedIdempotencyInput === undefined,
    });
    if (rawSub.idempotencyKey) {
      this.#idempotencyIndex.set(
        `${resolved.tenantId}\0${rawSub.taskType}\0${rawSub.idempotencyKey}`,
        taskId
      );
    }

    await this.#auditBestEffort({
      tenantId: resolved.tenantId,
      actorId: resolved.actorId,
      action: "background_task.submitted",
      resourceType: "background_task",
      resourceId: taskId,
      outcome: "succeeded",
      correlationId,
      metadataAllowlist: {
        taskType: record.taskType,
        ...(record.workflowExecutionId ? { workflowExecutionId: record.workflowExecutionId } : {}),
      },
    });

    if (this.#shuttingDown || this.#disposed) {
      const entry = this.#tasks.get(key)!;
      await this.#cancelPendingEntryForShutdown(entry, "worker_shutdown_cancelled");
      return this.#snapshotRecord(entry.record);
    }

    this.#queue.push(key);
    this.#schedulePump();
    return this.#snapshotRecord(record);
  }

  #schedulePump(): void {
    if (this.#pumpScheduled || this.#shuttingDown || this.#disposed) {
      return;
    }
    this.#pumpScheduled = true;
    queueMicrotask(() => {
      this.#pumpScheduled = false;
      this.#pumpQueue();
    });
  }

  #pumpQueue(): void {
    while (
      this.#runningCount < this.#maxConcurrent &&
      this.#queue.length > 0 &&
      !this.#shuttingDown &&
      !this.#disposed
    ) {
      const key = this.#queue.shift()!;
      const entry = this.#tasks.get(key);
      if (!entry || entry.record.status !== "pending") {
        continue;
      }
      entry.startedExecution = true;
      this.#runningCount += 1;
      void this.#executeEntry(key, entry);
    }
  }

  async #reauthorize(entry: InternalTaskEntry): Promise<{ readonly allowed: boolean; readonly reasonCode: string }> {
    const scopeCheck = await revalidateSealedScopeAsync(entry.scope, this.#acceptedAuthority);
    if (!scopeCheck.valid) {
      return { allowed: false, reasonCode: scopeCheck.reasonCode };
    }
    const rec = entry.record;
    const tenantContext: TenantContext = Object.freeze({
      tenantId: scopeCheck.tenantContext.tenantId,
      actorId: scopeCheck.tenantContext.actorId,
      roles: Object.freeze<string[]>([]) as string[],
      channel: "background_worker",
      correlationId: rec.correlationId,
    });
    const req: TaskExecutionAuthRequest = {
      tenantContext,
      taskId: rec.taskId,
      taskType: rec.taskType,
      submittedByActorId: rec.submittedByActorId,
      ...(rec.resourceId ? { resourceId: rec.resourceId } : {}),
      correlationId: rec.correlationId,
      ...(rec.causationId ? { causationId: rec.causationId } : {}),
      ...(rec.workflowExecutionId ? { workflowExecutionId: rec.workflowExecutionId } : {}),
    };

    try {
      let decision: AuthorizationDecision;
      if (this.#authorizeExecution) {
        decision = await this.#authorizeExecution(req);
      } else if (this.#authorizationService) {
        decision = await this.#authorizationService.authorize({
          tenantContext,
          action: entry.requiredPermission ?? `task.execute:${rec.taskType}`,
          resourceType: "background_task",
          resourceId: rec.resourceId ?? rec.taskId,
          resourceTenantId: rec.tenantId,
        });
      } else {
        return { allowed: false, reasonCode: "authorizer_unavailable" };
      }

      if (!decision || typeof decision !== "object" || decision.allowed !== true) {
        return {
          allowed: false,
          reasonCode:
            typeof decision?.reasonCode === "string" && decision.reasonCode.trim()
              ? decision.reasonCode
              : typeof decision?.reason === "string" && decision.reason.trim()
                ? decision.reason
                : "authorization_denied",
        };
      }
      // Re-validate authority & membership again after async authorizer awaits to close TOCTOU window.
      const postAuthScopeCheck = await revalidateSealedScopeAsync(entry.scope, this.#acceptedAuthority);
      if (!postAuthScopeCheck.valid) {
        return { allowed: false, reasonCode: postAuthScopeCheck.reasonCode };
      }
      return { allowed: true, reasonCode: "authorized" };
    } catch {
      return { allowed: false, reasonCode: "authority_unavailable" };
    }
  }

  #idempotencyInputFor(entry: InternalTaskEntry) {
    if (entry.record.idempotencyKey === undefined) {
      return undefined;
    }
    return {
      tenantId: entry.record.tenantId,
      operationId: `bg:${entry.record.taskType}`,
      key: entry.record.idempotencyKey,
      inputDigest: entry.record.inputDigest,
    };
  }

  async #releaseIdempotencyFailure(
    entry: InternalTaskEntry,
    reasonCode: string,
    retryable: boolean
  ): Promise<void> {
    if (entry.settledIdempotency) {
      return;
    }
    const idempotencyInput = this.#idempotencyInputFor(entry);
    entry.settledIdempotency = true;
    if (idempotencyInput) {
      await this.#idempotencyStore.fail(idempotencyInput, reasonCode, retryable);
    }
  }

  async #completeIdempotency(entry: InternalTaskEntry): Promise<void> {
    if (entry.settledIdempotency) {
      return;
    }
    const idempotencyInput = this.#idempotencyInputFor(entry);
    entry.settledIdempotency = true;
    if (idempotencyInput) {
      await this.#idempotencyStore.complete(idempotencyInput, entry.record.taskId);
    }
  }

  async #cancelPendingEntryForShutdown(
    entry: InternalTaskEntry,
    reason: string
  ): Promise<void> {
    if (this.#currentStatus(entry) !== "pending") {
      return;
    }
    const now = this.#nowIso();
    entry.controller.abort();
    entry.record = deepFreezeStorageValue({
      ...entry.record,
      status: "cancelled",
      cancellationReason: reason,
      completedAt: now,
      updatedAt: now,
    });
    await this.#releaseIdempotencyFailure(entry, reason, true);
    await this.#auditBestEffort({
      tenantId: entry.record.tenantId,
      actorId: entry.record.submittedByActorId,
      action: "background_task.shutdown_interrupted",
      resourceType: "background_task",
      resourceId: entry.record.taskId,
      outcome: "failed",
      reasonCode: reason,
      correlationId: entry.record.correlationId,
      metadataAllowlist: { taskType: entry.record.taskType, shutdownPhase: "queued" },
    });
    if (!entry.startedExecution) {
      entry.doneResolve();
    }
  }

  async #executeEntry(key: string, entry: InternalTaskEntry): Promise<void> {
    const handlerEntry = this.#handlers.get(entry.record.taskType);

    try {
      if (this.#shuttingDown || this.#disposed || this.#isEntryCancelled(entry)) {
        const status = this.#currentStatus(entry);
        if (status === "pending" || status === "running") {
          const reason = this.#abortRunningRequested ? "worker_shutdown_aborted" : "worker_shutdown_cancelled";
          const now = this.#nowIso();
          entry.record = deepFreezeStorageValue({
            ...entry.record,
            status: "cancelled",
            cancellationReason: entry.record.cancellationReason ?? reason,
            completedAt: now,
            updatedAt: now,
          });
          await this.#releaseIdempotencyFailure(entry, reason, true);
          await this.#auditBestEffort({
            tenantId: entry.record.tenantId,
            actorId: entry.record.submittedByActorId,
            action: "background_task.shutdown_interrupted",
            resourceType: "background_task",
            resourceId: entry.record.taskId,
            outcome: "failed",
            reasonCode: reason,
            correlationId: entry.record.correlationId,
            metadataAllowlist: { taskType: entry.record.taskType },
          });
        }
        return;
      }

      if (!handlerEntry) {
        const now = this.#nowIso();
        entry.record = deepFreezeStorageValue({
          ...entry.record,
          status: "failed",
          failureCode: "task_handler_not_registered",
          failureReason: "task_handler_not_registered",
          completedAt: now,
          updatedAt: now,
        });
        await this.#releaseIdempotencyFailure(entry, "task_handler_not_registered", false);
        return;
      }

      this.#activeControllers.set(key, entry.controller);
      const startedAt = this.#nowIso();
      entry.record = deepFreezeStorageValue({
        ...entry.record,
        status: "running",
        startedAt,
        updatedAt: startedAt,
      });

      while (!entry.controller.signal.aborted && !this.#disposed && !this.#shuttingDown) {
        const nextAttempt = entry.record.attemptCount + 1;
        entry.record = deepFreezeStorageValue({
          ...entry.record,
          attemptCount: nextAttempt,
          updatedAt: this.#nowIso(),
        });

        // Re-establish and re-validate authority on every attempt prior to running handler.
        const auth = await this.#reauthorize(entry);
        if (this.#isEntryCancelled(entry)) {
          break;
        }
        if (!auth.allowed) {
          const failedAt = this.#nowIso();
          entry.record = deepFreezeStorageValue({
            ...entry.record,
            status: "failed",
            failureCode: auth.reasonCode,
            failureReason: auth.reasonCode,
            completedAt: failedAt,
            updatedAt: failedAt,
          });
          await this.#releaseIdempotencyFailure(entry, auth.reasonCode, false);
          await this.#auditBestEffort({
            tenantId: entry.record.tenantId,
            actorId: entry.record.submittedByActorId,
            action: "background_task.reauthorization_denied",
            resourceType: "background_task",
            resourceId: entry.record.taskId,
            outcome: "denied",
            reasonCode: auth.reasonCode,
            correlationId: entry.record.correlationId,
            metadataAllowlist: { taskType: entry.record.taskType, attempt: nextAttempt },
          });
          return;
        }

        const execCtx: BackgroundTaskExecutionContext = Object.freeze({
          taskId: entry.record.taskId,
          tenantContext: Object.freeze({
            tenantId: entry.record.tenantId,
            actorId: entry.record.submittedByActorId,
            roles: Object.freeze<string[]>([]) as string[],
            channel: "background_worker",
            correlationId: entry.record.correlationId,
          }),
          taskType: entry.record.taskType,
          payload: clonePlainStorageValue(entry.payload),
          correlationId: entry.record.correlationId,
          ...(entry.record.causationId ? { causationId: entry.record.causationId } : {}),
          ...(entry.record.resourceId ? { resourceId: entry.record.resourceId } : {}),
          ...(entry.record.workflowExecutionId
            ? { workflowExecutionId: entry.record.workflowExecutionId }
            : {}),
          ...(entry.record.workflowStepId ? { workflowStepId: entry.record.workflowStepId } : {}),
          attempt: nextAttempt,
          signal: entry.controller.signal,
        });

        try {
          const rawOut = await handlerEntry.handler(execCtx);
          if (this.#isEntryCancelled(entry)) {
            await this.#releaseIdempotencyFailure(
              entry,
              entry.record.cancellationReason ?? "task_cancelled",
              true
            );
            return;
          }
          const safeOut = clonePlainStorageValue(rawOut, { rejectSecrets: true });
          const completedAt = this.#nowIso();
          entry.record = deepFreezeStorageValue({
            ...entry.record,
            status: "completed",
            output: safeOut,
            completedAt,
            updatedAt: completedAt,
          });
          await this.#completeIdempotency(entry);
          await this.#auditBestEffort({
            tenantId: entry.record.tenantId,
            actorId: entry.record.submittedByActorId,
            action: "background_task.completed",
            resourceType: "background_task",
            resourceId: entry.record.taskId,
            outcome: "succeeded",
            correlationId: entry.record.correlationId,
            metadataAllowlist: {
              taskType: entry.record.taskType,
              attempts: nextAttempt,
            },
          });
          return;
        } catch (err) {
          if (this.#isEntryCancelled(entry)) {
            await this.#releaseIdempotencyFailure(
              entry,
              entry.record.cancellationReason ?? "task_cancelled",
              true
            );
            return;
          }
          const sanitizedMsg = sanitizeStorageFailureMessage(
            err instanceof Error ? err.message : "background_task_failed"
          );
          const errCode =
            err instanceof StorageError
              ? err.code
              : typeof (err as { readonly code?: unknown })?.code === "string"
                ? (err as { readonly code: string }).code
                : "background_task_failed";

          const isNonRetryableErr =
            err instanceof StorageError &&
            (err.code === "unauthorized_access" ||
              err.code === "secret_payload_forbidden" ||
              err.code === "tenant_scope_mismatch");
          const codeAllowedForRetry =
            !handlerEntry.retryableErrorCodes || handlerEntry.retryableErrorCodes.has(errCode);

          const wantsRetry =
            !isNonRetryableErr && codeAllowedForRetry && nextAttempt < entry.record.maxAttempts;

          // Critical shutdown safety invariant:
          // Never re-enter retry loop once shutdown/dispose has started (Workstream D).
          const stoppedByShutdown = this.#shuttingDown || this.#disposed;
          if (wantsRetry && !stoppedByShutdown) {
            continue;
          }

          const failedAt = this.#nowIso();
          const finalFailureReason =
            wantsRetry && stoppedByShutdown
              ? `${sanitizedMsg};retry_aborted_on_shutdown`
              : sanitizedMsg;

          entry.record = deepFreezeStorageValue({
            ...entry.record,
            status: "failed",
            failureCode: errCode,
            failureReason: finalFailureReason,
            completedAt: failedAt,
            updatedAt: failedAt,
          });
          await this.#releaseIdempotencyFailure(
            entry,
            errCode,
            !isNonRetryableErr
          );
          await this.#auditBestEffort({
            tenantId: entry.record.tenantId,
            actorId: entry.record.submittedByActorId,
            action: "background_task.failed",
            resourceType: "background_task",
            resourceId: entry.record.taskId,
            outcome: "failed",
            reasonCode: errCode,
            correlationId: entry.record.correlationId,
            metadataAllowlist: {
              taskType: entry.record.taskType,
              attempts: nextAttempt,
              ...(wantsRetry && stoppedByShutdown ? { abortedRetryDueToShutdown: true } : {}),
            },
          });
          return;
        }
      }

      // Defensive safety invariant: if the while-loop exited without transitioning to a terminal
      // state (e.g., cancelled during #reauthorize or interrupted at shutdown check), finalize deterministically.
      const residualStatus = this.#currentStatus(entry);
      if (residualStatus === "running" || residualStatus === "pending") {
        const endedAt = this.#nowIso();
        const aborted = entry.controller.signal.aborted || this.#abortRunningRequested || this.#disposed;
        if (aborted) {
          const reason = entry.record.cancellationReason ?? "worker_shutdown_aborted";
          entry.record = deepFreezeStorageValue({
            ...entry.record,
            status: "cancelled",
            cancellationReason: reason,
            completedAt: endedAt,
            updatedAt: endedAt,
          });
          await this.#releaseIdempotencyFailure(entry, reason, true);
        } else {
          entry.record = deepFreezeStorageValue({
            ...entry.record,
            status: "failed",
            failureCode: "worker_shutdown_interrupted",
            failureReason: "worker_shutdown_interrupted",
            completedAt: endedAt,
            updatedAt: endedAt,
          });
          await this.#releaseIdempotencyFailure(entry, "worker_shutdown_interrupted", true);
        }
      }
    } finally {
      this.#activeControllers.delete(key);
      this.#runningCount -= 1;
      entry.doneResolve();
      this.#pumpQueue();
    }
  }

  async getTask(scope: TrustedTenantScope, taskId: Identifier): Promise<BackgroundTaskRecord | undefined> {
    const resolved = this.#resolveScope(scope);
    if (typeof taskId !== "string" || !taskId.trim()) {
      throw new StorageError("validation_failed", "invalid_task_id");
    }
    const entry = this.#tasks.get(`${resolved.tenantId}\0${taskId}`);
    if (!entry || entry.record.tenantId !== resolved.tenantId) {
      return undefined;
    }
    return this.#snapshotRecord(entry.record);
  }

  async listTasks(
    scope: TrustedTenantScope,
    filter?: { readonly status?: BackgroundTaskStatus; readonly taskType?: string }
  ): Promise<readonly BackgroundTaskRecord[]> {
    const resolved = this.#resolveScope(scope);
    const prefix = `${resolved.tenantId}\0`;
    const items: BackgroundTaskRecord[] = [];
    for (const [k, entry] of this.#tasks.entries()) {
      if (!k.startsWith(prefix) || entry.record.tenantId !== resolved.tenantId) {
        continue;
      }
      if (filter?.status && entry.record.status !== filter.status) {
        continue;
      }
      if (filter?.taskType && entry.record.taskType !== filter.taskType) {
        continue;
      }
      items.push(this.#snapshotRecord(entry.record));
    }
    return Object.freeze(items);
  }

  async cancel(
    scope: TrustedTenantScope,
    taskId: Identifier,
    reason: string
  ): Promise<BackgroundTaskRecord> {
    const resolved = this.#resolveScope(scope);
    if (typeof taskId !== "string" || !taskId.trim() || !reason.trim()) {
      throw new StorageError("validation_failed", "invalid_cancellation_request");
    }
    const key = `${resolved.tenantId}\0${taskId}`;
    const entry = this.#tasks.get(key);
    if (!entry || entry.record.tenantId !== resolved.tenantId) {
      throw new StorageError("task_not_found", `task_not_found:${taskId}`, taskId);
    }
    if (
      entry.record.status === "completed" ||
      entry.record.status === "failed" ||
      entry.record.status === "cancelled"
    ) {
      throw new StorageError("task_conflict", `task_already_${entry.record.status}`, taskId);
    }
    entry.controller.abort();
    const now = this.#nowIso();
    const sanitizedReason = sanitizeStorageFailureMessage(reason);
    entry.record = deepFreezeStorageValue({
      ...entry.record,
      status: "cancelled",
      cancellationReason: sanitizedReason,
      completedAt: now,
      updatedAt: now,
    });
    await this.#releaseIdempotencyFailure(entry, "task_cancelled", true);
    await this.#auditBestEffort({
      tenantId: entry.record.tenantId,
      actorId: resolved.actorId,
      action: "background_task.cancelled",
      resourceType: "background_task",
      resourceId: taskId,
      outcome: "succeeded",
      reasonCode: "task_cancelled",
      correlationId: entry.record.correlationId,
      metadataAllowlist: { taskType: entry.record.taskType },
    });
    if (!entry.startedExecution) {
      entry.doneResolve();
    }
    return this.#snapshotRecord(entry.record);
  }

  async waitForTask(scope: TrustedTenantScope, taskId: Identifier): Promise<BackgroundTaskRecord | undefined> {
    const resolved = this.#resolveScope(scope);
    const entry = this.#tasks.get(`${resolved.tenantId}\0${taskId}`);
    if (!entry || entry.record.tenantId !== resolved.tenantId) {
      return undefined;
    }
    await entry.donePromise;
    return this.#snapshotRecord(entry.record);
  }

  async waitForIdle(): Promise<void> {
    const pending = [...this.#tasks.values()].map((e) => e.donePromise);
    await Promise.all(pending);
  }

  async #abortActiveEntries(): Promise<void> {
    const now = this.#nowIso();
    for (const [key, controller] of this.#activeControllers.entries()) {
      controller.abort();
      const entry = this.#tasks.get(key);
      if (entry && this.#currentStatus(entry) === "running") {
        entry.record = deepFreezeStorageValue({
          ...entry.record,
          status: "cancelled",
          cancellationReason: "worker_shutdown_aborted",
          completedAt: now,
          updatedAt: now,
        });
        await this.#releaseIdempotencyFailure(entry, "worker_shutdown_aborted", true);
        await this.#auditBestEffort({
          tenantId: entry.record.tenantId,
          actorId: entry.record.submittedByActorId,
          action: "background_task.shutdown_interrupted",
          resourceType: "background_task",
          resourceId: entry.record.taskId,
          outcome: "failed",
          reasonCode: "worker_shutdown_aborted",
          correlationId: entry.record.correlationId,
          metadataAllowlist: { taskType: entry.record.taskType, shutdownPhase: "running" },
        });
      }
    }
  }

  async shutdown(options: { readonly abortRunning?: boolean } = {}): Promise<void> {
    if (options.abortRunning) {
      this.#abortRunningRequested = true;
      await this.#abortActiveEntries();
    }
    if (this.#shutdownPromise) {
      return this.#shutdownPromise;
    }

    this.#shuttingDown = true;
    this.#shutdownPromise = (async () => {
      // Cancel every queued pending entry before draining active execution
      while (this.#queue.length > 0) {
        const key = this.#queue.shift()!;
        const entry = this.#tasks.get(key);
        if (entry && this.#currentStatus(entry) === "pending") {
          await this.#cancelPendingEntryForShutdown(entry, "worker_shutdown_cancelled");
        }
      }

      if (this.#abortRunningRequested) {
        await this.#abortActiveEntries();
      }

      await this.waitForIdle();

      // Guarantee zero lingering pending/running tasks remain across entire registry
      for (const entry of this.#tasks.values()) {
        const st = this.#currentStatus(entry);
        if (st === "pending") {
          await this.#cancelPendingEntryForShutdown(entry, "worker_shutdown_cancelled");
        } else if (st === "running") {
          const endNow = this.#nowIso();
          entry.record = deepFreezeStorageValue({
            ...entry.record,
            status: "failed",
            failureCode: "worker_shutdown_interrupted",
            failureReason: "worker_shutdown_interrupted",
            completedAt: endNow,
            updatedAt: endNow,
          });
          await this.#releaseIdempotencyFailure(entry, "worker_shutdown_interrupted", true);
        }
      }

      this.#disposed = true;
    })();

    return this.#shutdownPromise;
  }

  async dispose(): Promise<void> {
    await this.shutdown({ abortRunning: true });
  }

  #currentStatus(entry: InternalTaskEntry): BackgroundTaskStatus {
    return entry.record.status;
  }

  #isEntryCancelled(entry: InternalTaskEntry): boolean {
    const status: BackgroundTaskStatus = entry.record.status;
    return entry.controller.signal.aborted || status === "cancelled";
  }
}
