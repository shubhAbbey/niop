import type {
  IdempotencyLookupRecord,
  IdempotencyReservation,
  IdempotencyReserveResult,
  IdempotencyStore,
  StorageCapabilities,
  TenantScope,
  TenantScopedPageQuery,
  TenantScopedPageResult,
  TenantScopedRepository,
  VersionedRecord,
} from "@niop/storage-ports";
import { clonePlainSafe, isValidCanonicalId } from "./definition.js";

export type WorkflowStatus =
  | "created"
  | "queued"
  | "pending"
  | "running"
  | "waiting_approval"
  | "waiting_external"
  | "retry_scheduled"
  | "completed"
  | "failed"
  | "rejected"
  | "expired"
  | "cancelled";

export interface WorkflowTransitionRecord {
  readonly from: WorkflowStatus | null;
  readonly to: WorkflowStatus;
  readonly stepId: string;
  readonly reason: string;
  readonly occurredAt: string;
  readonly eventId?: string;
}

export interface WorkflowPendingApprovalMetadata {
  readonly tenantId: string;
  readonly executionId: string;
  readonly workflowId: string;
  readonly workflowVersion: string;
  readonly definitionDigest: string;
  readonly stepId: string;
  readonly toolId?: string;
  readonly resourceId?: string;
  readonly payloadDigest: string;
  readonly actionDigest: string;
  readonly requiresHumanApproval: boolean;
  readonly requestedAt: string;
}

export interface WorkflowApprovedActionBinding {
  readonly approvalId: string;
  readonly tenantId: string;
  readonly executionId: string;
  readonly workflowId: string;
  readonly workflowVersion: string;
  readonly stepId: string;
  readonly toolId?: string;
  readonly resourceId?: string;
  readonly payloadDigest: string;
  readonly actionDigest: string;
  readonly approverId?: string;
  readonly expiresAt?: string;
  readonly approvedAt: string;
}

export type WorkflowSideEffectStatus =
  | "none"
  | "attempted"
  | "completed"
  | "failed";

export interface WorkflowStepExecutionRecord {
  readonly stepId: string;
  readonly visitIndex: number;
  readonly attemptCount: number;
  readonly state: "entered" | "started" | "completed" | "failed" | "timed_out" | "cancelled";
  readonly sideEffectRequired: boolean;
  readonly sideEffectStatus: WorkflowSideEffectStatus;
  readonly requiresCompensation: boolean;
  readonly enteredAt: string;
  readonly startedAt?: string;
  readonly completedAt?: string;
  readonly completionSequence?: number;
  readonly logicalIdempotencyKey?: string;
  readonly compensationStepRef?: string;
}

export interface WorkflowSanitizedFailure {
  readonly code: string;
  readonly message: string;
  readonly stepId: string;
  readonly transient: boolean;
  readonly occurredAt: string;
}

export interface WorkflowCompensationEntry {
  readonly tenantId: string;
  readonly executionId: string;
  readonly stepId: string;
  readonly visitIndex: number;
  readonly compensationStepRef: string;
  readonly reversible: boolean;
  readonly order: number;
  readonly status: "pending_hook";
}

export interface WorkflowMockNotice {
  readonly isMock: true;
  readonly adapterId: string;
  readonly notice: string;
}

/**
 * Tenant-scoped workflow execution state record.
 * Maintains compatibility with M1-06 starter fields while adding M1-07 lifecycle metadata.
 */
export interface WorkflowExecution {
  id: string;
  tenantId: string;
  workflowId: string;
  workflowVersion?: string;
  definitionDigest?: string;
  status: WorkflowStatus;
  currentStep: string;
  idempotencyKey: string;
  correlationId?: string;
  causationId?: string;
  version?: number;
  attemptCount?: number;
  maxAttempts?: number;
  nextRetryAt?: string;
  lastRetryDelayMs?: number;
  timeoutAt?: string;
  stepDeadlineAt?: string;
  waitDeadlineAt?: string;
  waitType?: "approval" | "external";
  waitToken?: string;
  waitReason?: string;
  pendingApprovalMetadata?: WorkflowPendingApprovalMetadata;
  approvedActionBinding?: WorkflowApprovedActionBinding;
  consumedEventIds?: readonly string[];
  stepExecutions?: readonly WorkflowStepExecutionRecord[];
  input?: unknown;
  inputDigest?: string;
  output?: unknown;
  compensationPlan?: readonly WorkflowCompensationEntry[];
  sanitizedFailure?: WorkflowSanitizedFailure;
  transitionHistory?: readonly WorkflowTransitionRecord[];
  mockNotices?: readonly WorkflowMockNotice[];
  cancellationReason?: string;
  completedAt?: string;
  createdAt: string;
  updatedAt: string;
}

export interface WorkflowExecutionRecord
  extends VersionedRecord,
    Omit<WorkflowExecution, "id" | "version" | "createdAt" | "updatedAt"> {
  readonly id: string;
  readonly version: number;
  readonly createdAt: string;
  readonly updatedAt: string;
}

export interface WorkflowStatePort {
  create(execution: WorkflowExecution): Promise<void>;
  get(tenantId: string, executionId: string): Promise<WorkflowExecution | undefined>;
  update(tenantId: string, executionId: string, patch: Partial<WorkflowExecution>): Promise<void>;
  findByIdempotencyKey(
    tenantId: string,
    idempotencyKey: string
  ): Promise<WorkflowExecution | undefined>;
  compareAndSwapUpdate(
    tenantId: string,
    executionId: string,
    expectedVersion: number,
    nextState: WorkflowExecutionRecord
  ): Promise<WorkflowExecutionRecord>;
}

/**
 * Process-local ephemeral `IdempotencyStore` implementation conforming to `@niop/storage-ports`
 * (ADR-008 Option A). Does not survive process restart or coordinate across multiple instances.
 */
export class InMemoryIdempotencyStore implements IdempotencyStore {
  readonly durability = "ephemeral" as const;
  readonly capabilities: StorageCapabilities = Object.freeze({
    durability: "ephemeral",
    sharedAcrossInstances: false,
    transactions: "single_record",
    atomicCompareAndSwap: false,
  });

  private readonly entries = new Map<string, IdempotencyLookupRecord>();
  private readonly nowProvider: () => string;

  constructor(nowProvider: () => string = () => new Date().toISOString()) {
    this.nowProvider = nowProvider;
  }

  private buildKey(tenantId: string, operationId: string, key: string): string {
    if (!tenantId.trim() || !operationId.trim() || !key.trim()) {
      throw new Error("invalid_idempotency_scope");
    }
    return `${tenantId}\0${operationId}\0${key}`;
  }

  async reserve(input: IdempotencyReservation): Promise<IdempotencyReserveResult> {
    if (!input.inputDigest.trim()) {
      throw new Error("invalid_input_digest");
    }
    const composite = this.buildKey(input.tenantId, input.operationId, input.key);
    const existing = this.entries.get(composite);
    if (!existing) {
      this.entries.set(composite, {
        status: "reserved",
        inputDigest: input.inputDigest,
        updatedAt: this.nowProvider(),
      });
      return "reserved";
    }
    if (existing.inputDigest !== input.inputDigest) {
      return "conflict";
    }
    if (existing.status === "completed") {
      return "already_completed";
    }
    if (existing.status === "failed" && existing.retryable === true) {
      this.entries.set(composite, {
        status: "reserved",
        inputDigest: input.inputDigest,
        updatedAt: this.nowProvider(),
      });
      return "reserved";
    }
    return existing.status === "failed" ? "conflict" : "already_reserved";
  }

  async complete(input: IdempotencyReservation, resultRef: string): Promise<void> {
    const composite = this.buildKey(input.tenantId, input.operationId, input.key);
    const existing = this.entries.get(composite);
    if (existing && existing.inputDigest !== input.inputDigest) {
      throw new Error("idempotency_conflict");
    }
    this.entries.set(composite, {
      status: "completed",
      inputDigest: input.inputDigest,
      resultRef,
      updatedAt: this.nowProvider(),
    });
  }

  async fail(input: IdempotencyReservation, failureCode: string, retryable: boolean): Promise<void> {
    const composite = this.buildKey(input.tenantId, input.operationId, input.key);
    const existing = this.entries.get(composite);
    if (existing && existing.inputDigest !== input.inputDigest) {
      throw new Error("idempotency_conflict");
    }
    this.entries.set(composite, {
      status: "failed",
      inputDigest: input.inputDigest,
      failureCode,
      retryable,
      updatedAt: this.nowProvider(),
    });
  }

  async lookup(
    tenantId: string,
    operationId: string,
    key: string
  ): Promise<IdempotencyLookupRecord | undefined> {
    if (!tenantId.trim() || !operationId.trim() || !key.trim()) {
      return undefined;
    }
    const found = this.entries.get(`${tenantId}\0${operationId}\0${key}`);
    return found ? (clonePlainSafe(found) as IdempotencyLookupRecord) : undefined;
  }
}

/**
 * Process-local ephemeral workflow execution state adapter for tests and local demos.
 * Does not survive process restart or coordinate across multiple instances (ADR-008 Option A).
 */
export class InMemoryWorkflowState implements WorkflowStatePort {
  readonly durability = "ephemeral" as const;
  readonly capabilities: StorageCapabilities = Object.freeze({
    durability: "ephemeral",
    sharedAcrossInstances: false,
    transactions: "single_record",
    atomicCompareAndSwap: true,
  });

  private readonly rows = new Map<string, WorkflowExecutionRecord>();
  private readonly idempotencyIndex = new Map<string, string>();
  private readonly nowProvider: () => string;

  constructor(nowProvider: () => string = () => new Date().toISOString()) {
    this.nowProvider = nowProvider;
  }

  private assertValidScope(tenantId: string, executionId: string): string {
    if (!tenantId.trim() || !executionId.trim()) {
      throw new Error("tenant_and_execution_id_required");
    }
    return `${tenantId}\0${executionId}`;
  }

  async create(row: WorkflowExecution): Promise<void> {
    if (!row.tenantId.trim() || !row.id.trim()) {
      throw new Error("tenant_and_execution_id_required");
    }
    const key = `${row.tenantId}\0${row.id}`;
    if (this.rows.has(key)) {
      throw new Error("execution_already_exists");
    }
    const hasIdempotencyKey = Boolean(row.idempotencyKey && row.idempotencyKey.trim());
    const idemMapKey = hasIdempotencyKey ? `${row.tenantId}\0${row.idempotencyKey}` : undefined;
    if (idemMapKey && this.idempotencyIndex.has(idemMapKey)) {
      throw new Error("idempotency_key_already_exists");
    }
    const normalized: WorkflowExecutionRecord = {
      ...(clonePlainSafe(row) as WorkflowExecution),
      version: typeof row.version === "number" && Number.isSafeInteger(row.version) && row.version >= 1
        ? row.version
        : 1,
    };
    this.rows.set(key, normalized);
    if (idemMapKey) {
      this.idempotencyIndex.set(idemMapKey, row.id);
    }
  }

  async get(tenantId: string, executionId: string): Promise<WorkflowExecutionRecord | undefined> {
    if (!tenantId.trim() || !executionId.trim()) {
      return undefined;
    }
    const row = this.rows.get(`${tenantId}\0${executionId}`);
    return row ? (clonePlainSafe(row) as WorkflowExecutionRecord) : undefined;
  }

  async findByIdempotencyKey(
    tenantId: string,
    idempotencyKey: string
  ): Promise<WorkflowExecutionRecord | undefined> {
    if (!tenantId.trim() || !idempotencyKey.trim()) {
      return undefined;
    }
    const execId = this.idempotencyIndex.get(`${tenantId}\0${idempotencyKey}`);
    if (!execId) {
      return undefined;
    }
    return this.get(tenantId, execId);
  }

  async update(
    tenantId: string,
    executionId: string,
    patch: Partial<WorkflowExecution>
  ): Promise<void> {
    const key = this.assertValidScope(tenantId, executionId);
    const current = this.rows.get(key);
    if (!current) {
      throw new Error("execution_not_found");
    }
    const safePatch = clonePlainSafe(patch) as Partial<WorkflowExecution>;
    this.rows.set(key, {
      ...current,
      ...safePatch,
      tenantId,
      id: executionId,
      version: current.version + 1,
      updatedAt:
        typeof safePatch.updatedAt === "string" && safePatch.updatedAt.trim()
          ? safePatch.updatedAt
          : this.nowProvider(),
    });
  }

  async compareAndSwapUpdate(
    tenantId: string,
    executionId: string,
    expectedVersion: number,
    nextState: WorkflowExecutionRecord
  ): Promise<WorkflowExecutionRecord> {
    const key = this.assertValidScope(tenantId, executionId);
    if (!Number.isSafeInteger(expectedVersion) || expectedVersion < 1) {
      throw new Error("invalid_expected_version");
    }
    if (
      (nextState.tenantId && nextState.tenantId !== tenantId) ||
      (nextState.id && nextState.id !== executionId)
    ) {
      throw new Error("tenant_or_execution_mismatch");
    }
    const current = this.rows.get(key);
    if (!current) {
      throw new Error("execution_not_found");
    }
    if (current.version !== expectedVersion) {
      throw new Error("version_conflict");
    }
    const stored: WorkflowExecutionRecord = {
      ...(clonePlainSafe(nextState) as WorkflowExecution),
      tenantId,
      id: executionId,
      version: expectedVersion + 1,
    };
    this.rows.set(key, stored);
    return clonePlainSafe(stored) as WorkflowExecutionRecord;
  }

  async list(
    tenantId: string,
    query?: TenantScopedPageQuery
  ): Promise<TenantScopedPageResult<WorkflowExecutionRecord>> {
    if (!isValidCanonicalId(tenantId)) {
      throw new Error("tenant_id_required");
    }
    const allForTenant: WorkflowExecutionRecord[] = [];
    const prefix = `${tenantId}\0`;
    for (const [k, row] of this.rows.entries()) {
      if (k.startsWith(prefix)) {
        allForTenant.push(clonePlainSafe(row) as WorkflowExecutionRecord);
      }
    }
    allForTenant.sort((a, b) => (a.createdAt < b.createdAt ? -1 : a.createdAt > b.createdAt ? 1 : a.id.localeCompare(b.id)));
    const limit = Math.max(1, Math.min(100, Math.trunc(query?.limit ?? 25)));
    let startIndex = 0;
    if (query?.cursor) {
      const idx = allForTenant.findIndex((item) => item.id === query.cursor);
      startIndex = idx >= 0 ? idx + 1 : allForTenant.length;
    }
    const slice = allForTenant.slice(startIndex, startIndex + limit);
    const hasMore = startIndex + limit < allForTenant.length;
    const nextCursor = hasMore && slice.length > 0 ? slice[slice.length - 1]!.id : undefined;
    return { items: slice, ...(nextCursor ? { nextCursor } : {}) };
  }

  async delete(tenantId: string, executionId: string, expectedVersion: number): Promise<void> {
    const key = this.assertValidScope(tenantId, executionId);
    const current = this.rows.get(key);
    if (!current) {
      throw new Error("execution_not_found");
    }
    if (current.version !== expectedVersion) {
      throw new Error("version_conflict");
    }
    this.rows.delete(key);
    if (current.idempotencyKey) {
      this.idempotencyIndex.delete(`${tenantId}\0${current.idempotencyKey}`);
    }
  }

  /**
   * Adapts this workflow store directly to `@niop/storage-ports` `TenantScopedRepository`.
   */
  asTenantScopedRepository(): TenantScopedRepository<WorkflowExecutionRecord> {
    const self = this;
    return {
      async get(scope: TenantScope, id: string) {
        return self.get(scope.tenantId, id);
      },
      async list(scope: TenantScope, query?: TenantScopedPageQuery) {
        return self.list(scope.tenantId, query);
      },
      async create(scope: TenantScope, value: WorkflowExecutionRecord) {
        if (!isValidCanonicalId(scope.tenantId) || value.tenantId !== scope.tenantId) {
          throw new Error("tenant_scope_mismatch");
        }
        await self.create(value);
      },
      async update(scope: TenantScope, value: WorkflowExecutionRecord, expectedVersion: number) {
        if (!isValidCanonicalId(scope.tenantId) || value.tenantId !== scope.tenantId) {
          throw new Error("tenant_scope_mismatch");
        }
        return self.compareAndSwapUpdate(scope.tenantId, value.id, expectedVersion, value);
      },
      async delete(scope: TenantScope, id: string, expectedVersion: number) {
        await self.delete(scope.tenantId, id, expectedVersion);
      },
    };
  }
}
