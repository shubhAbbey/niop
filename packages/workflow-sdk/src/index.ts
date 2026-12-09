import type { WorkflowDefinition } from "@niop/core-contracts";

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

export interface WorkflowExecution {
  id: string;
  tenantId: string;
  workflowId: string;
  status: WorkflowStatus;
  currentStep: string;
  idempotencyKey: string;
  createdAt: string;
  updatedAt: string;
}

export interface WorkflowStatePort {
  create(execution: WorkflowExecution): Promise<void>;
  get(tenantId: string, executionId: string): Promise<WorkflowExecution | undefined>;
  update(tenantId: string, executionId: string, patch: Partial<WorkflowExecution>): Promise<void>;
}

export interface WorkflowDefinitionRegistryPort {
  register(definition: WorkflowDefinition): void;
  get(workflowId: string, version?: string): WorkflowDefinition | undefined;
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

/**
 * Process-local ephemeral workflow execution state adapter for tests and local demos.
 * Does not survive process restart or coordinate across multiple instances (ADR-008 Option A).
 */
export class InMemoryWorkflowState implements WorkflowStatePort {
  readonly durability = "ephemeral" as const;
  private readonly rows = new Map<string, WorkflowExecution>();

  async create(row: WorkflowExecution): Promise<void> {
    if (!row.tenantId.trim() || !row.id.trim()) {
      throw new Error("tenant_and_execution_id_required");
    }
    const key = `${row.tenantId}:${row.id}`;
    if (this.rows.has(key)) throw new Error("execution_already_exists");
    this.rows.set(key, structuredClone(row));
  }

  async get(tenantId: string, executionId: string): Promise<WorkflowExecution | undefined> {
    if (!tenantId.trim() || !executionId.trim()) return undefined;
    const row = this.rows.get(`${tenantId}:${executionId}`);
    return row ? structuredClone(row) : undefined;
  }

  async update(tenantId: string, executionId: string, patch: Partial<WorkflowExecution>): Promise<void> {
    const key = `${tenantId}:${executionId}`;
    const current = this.rows.get(key);
    if (!current) throw new Error("execution_not_found");
    this.rows.set(key, {
      ...current,
      ...patch,
      tenantId,
      id: executionId,
      updatedAt: new Date().toISOString(),
    });
  }
}
