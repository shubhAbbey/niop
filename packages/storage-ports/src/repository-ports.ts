/**
 * Product-agnostic persistence, object-storage, outbox, queue, and idempotency ports.
 *
 * Under ADR-008 Option A, domain packages depend solely on these ports.
 * Concrete durable adapters (e.g., PostgreSQL, durable queues) belong in
 * separate adapter packages and must pass the conformance suite before production use.
 */

export interface StorageCapabilities {
  readonly durability: "ephemeral" | "durable";
  readonly sharedAcrossInstances: boolean;
  readonly transactions: "none" | "single_record" | "multi_record";
  readonly atomicCompareAndSwap: boolean;
}

export interface TenantScope {
  readonly tenantId: string;
}

export interface VersionedRecord {
  readonly id: string;
  readonly version: number;
  readonly createdAt: string;
  readonly updatedAt: string;
}

export interface TenantScopedPageQuery {
  readonly limit?: number;
  readonly cursor?: string;
}

export interface TenantScopedPageResult<T> {
  readonly items: T[];
  readonly nextCursor?: string;
}

export interface TenantScopedRepository<T extends VersionedRecord> {
  get(scope: TenantScope, id: string): Promise<T | undefined>;
  list(scope: TenantScope, query?: TenantScopedPageQuery): Promise<TenantScopedPageResult<T>>;
  create(scope: TenantScope, value: T): Promise<void>;
  update(scope: TenantScope, value: T, expectedVersion: number): Promise<T>;
  delete(scope: TenantScope, id: string, expectedVersion: number): Promise<void>;
}

export interface TransactionManager {
  readonly capabilities: StorageCapabilities;
  runInTransaction<T>(operation: () => Promise<T>): Promise<T>;
}

export interface IdempotencyReservation {
  readonly tenantId: string;
  readonly operationId: string;
  readonly key: string;
  readonly inputDigest: string;
}

export type IdempotencyReserveResult =
  | "reserved"
  | "already_reserved"
  | "already_completed"
  | "conflict";

export interface IdempotencyLookupRecord {
  readonly status: "reserved" | "completed" | "failed";
  readonly inputDigest: string;
  readonly resultRef?: string;
  readonly failureCode?: string;
  readonly retryable?: boolean;
  readonly updatedAt: string;
}

export interface IdempotencyStore {
  reserve(input: IdempotencyReservation): Promise<IdempotencyReserveResult>;
  complete(input: IdempotencyReservation, resultRef: string): Promise<void>;
  fail(input: IdempotencyReservation, failureCode: string, retryable: boolean): Promise<void>;
  lookup(tenantId: string, operationId: string, key: string): Promise<IdempotencyLookupRecord | undefined>;
}

export interface ObjectRef {
  readonly tenantId: string;
  readonly key: string;
  readonly versionId?: string;
}

export interface ObjectPutInput {
  readonly contentType: string;
  readonly body: Uint8Array;
  readonly contentSha256: string;
  readonly metadata?: Readonly<Record<string, string>>;
}

export interface ObjectMetadata {
  readonly ref: ObjectRef;
  readonly contentType: string;
  readonly sizeBytes: number;
  readonly contentSha256: string;
  readonly createdAt: string;
}

export interface ObjectGetResult {
  readonly metadata: ObjectMetadata;
  readonly body: Uint8Array;
}

export interface ObjectStoragePort {
  put(scope: TenantScope, key: string, input: ObjectPutInput): Promise<ObjectMetadata>;
  get(scope: TenantScope, key: string): Promise<ObjectGetResult | undefined>;
  head(scope: TenantScope, key: string): Promise<ObjectMetadata | undefined>;
  delete(scope: TenantScope, key: string): Promise<void>;
}

export interface OutboxEventInput {
  readonly tenantId?: string;
  readonly eventType: string;
  readonly aggregateType: string;
  readonly aggregateId: string;
  readonly correlationId: string;
  readonly payloadJson: string;
}

export interface OutboxRecord extends OutboxEventInput {
  readonly id: string;
  readonly status: "pending" | "dispatched" | "failed";
  readonly attempts: number;
  readonly createdAt: string;
  readonly dispatchedAt?: string;
}

export interface OutboxStore {
  append(event: OutboxEventInput): Promise<OutboxRecord>;
  claimPending(limit: number): Promise<OutboxRecord[]>;
  markDispatched(eventId: string): Promise<void>;
  markFailed(eventId: string, reason: string): Promise<void>;
}

export interface QueueMessageInput<TPayload = unknown> {
  readonly tenantId: string;
  readonly topic: string;
  readonly payload: TPayload;
  readonly correlationId: string;
  readonly idempotencyKey?: string;
}

export interface QueueMessage<TPayload = unknown> extends QueueMessageInput<TPayload> {
  readonly messageId: string;
  readonly attempt: number;
  readonly enqueuedAt: string;
}

export interface QueuePort {
  readonly capabilities: StorageCapabilities;
  enqueue<TPayload>(message: QueueMessageInput<TPayload>): Promise<QueueMessage<TPayload>>;
  ack(messageId: string): Promise<void>;
  nack(messageId: string, requeue: boolean, reason?: string): Promise<void>;
}

export interface StorageHealthReport {
  readonly healthy: boolean;
  readonly durability: StorageCapabilities["durability"];
  readonly sharedAcrossInstances: boolean;
  readonly warning?: string;
}

export interface StorageAdapter {
  readonly capabilities: StorageCapabilities;
  readonly repositories: Readonly<Record<string, unknown>>;
  readonly idempotency: IdempotencyStore;
  health(): Promise<StorageHealthReport>;
}

/**
 * Validates that a tenant scope carries a non-empty tenantId before accessing storage.
 */
export function assertNonEmptyTenantScope(scope: TenantScope): void {
  if (!scope || typeof scope.tenantId !== "string" || !scope.tenantId.trim()) {
    throw new Error("tenant_scope_required");
  }
}
