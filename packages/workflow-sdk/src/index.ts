export type WorkflowStatus = "pending" | "running" | "waiting_approval" | "completed" | "failed" | "cancelled";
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
export class InMemoryWorkflowState implements WorkflowStatePort {
  private readonly rows = new Map<string, WorkflowExecution>();
  async create(row: WorkflowExecution): Promise<void> {
    const key = `${row.tenantId}:${row.id}`;
    if (this.rows.has(key)) throw new Error("execution_already_exists");
    this.rows.set(key, structuredClone(row));
  }
  async get(tenantId: string, executionId: string): Promise<WorkflowExecution | undefined> {
    const row = this.rows.get(`${tenantId}:${executionId}`);
    return row ? structuredClone(row) : undefined;
  }
  async update(tenantId: string, executionId: string, patch: Partial<WorkflowExecution>): Promise<void> {
    const key = `${tenantId}:${executionId}`;
    const current = this.rows.get(key);
    if (!current) throw new Error("execution_not_found");
    this.rows.set(key, { ...current, ...patch, tenantId, id: executionId, updatedAt: new Date().toISOString() });
  }
}
