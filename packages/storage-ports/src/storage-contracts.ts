import type { AuditSinkPort, Identifier, IsoTimestamp, TenantContext } from "@niop/core-contracts";
import type { PlatformStorageCapabilities } from "./capabilities.js";
import type {
  IdempotencyReservation,
  IdempotencyStore,
  ObjectGetResult,
  ObjectMetadata,
  ObjectPutInput,
  ObjectStoragePort,
  OutboxRecord,
  QueueMessage,
  StorageAdapter,
  TenantScope,
  TenantScopedPageQuery,
  TenantScopedPageResult,
  TenantScopedRepository,
  TransactionManager,
  VersionedRecord,
} from "./repository-ports.js";

/**
 * Mandatory shape for records owned by a tenant and stored in tenant-scoped repositories.
 */
export interface TenantBoundRecord extends VersionedRecord {
  readonly tenantId: Identifier;
}

/**
 * Authoritative verifier callback that proves a candidate context originated from trusted
 * server authentication/session state rather than caller-supplied JSON.
 */
export type TenantContextAuthorityVerifier = (candidate: unknown) => TenantContext | undefined;

/**
 * Pre-established authority handle injected into storage/background adapters during trusted
 * server composition. Ordinary consumers cannot mint authorities via public package exports.
 */
export interface TrustedTenantScopeAuthority {
  readonly authorityName: string;
  issueScope(rawContext: unknown): TrustedTenantScope;
}

/**
 * Server-derived trusted tenant handle structurally compatible with `TenantScope`.
 */
export interface TrustedTenantScope extends TenantScope {
  readonly tenantId: Identifier;
  readonly actorId: Identifier;
  readonly correlationId: Identifier;
}

/**
 * Privileged infrastructure system-worker identity & handle (Model B).
 */
export interface SystemWorkerIdentity {
  readonly workerId: Identifier;
  readonly roles: readonly string[];
  readonly correlationId: Identifier;
}

export type SystemWorkerAuthorityVerifier = (candidate: unknown) => SystemWorkerIdentity | undefined;

export interface SystemWorkerAuthority {
  readonly workerSystemName: string;
  issueHandle(rawWorker: unknown): SystemWorkerHandle;
}

export interface SystemWorkerHandle {
  readonly workerId: Identifier;
  readonly correlationId: Identifier;
}

/**
 * Database-agnostic attribute equality filter with explicit cursor pagination.
 */
export interface StorageFilterQuery<T extends TenantBoundRecord> extends TenantScopedPageQuery {
  readonly equals?: Partial<Omit<T, "tenantId">>;
  readonly ids?: readonly Identifier[];
}

/**
 * Extended tenant-scoped repository adding safe generic filtering, atomic CAS transforms,
 * and strict trusted tenant ownership enforcement on top of `TenantScopedRepository<T>`.
 */
export interface ManagedTenantRepository<T extends TenantBoundRecord>
  extends TenantScopedRepository<T> {
  query(scope: TrustedTenantScope, filter?: StorageFilterQuery<T>): Promise<TenantScopedPageResult<T>>;
  compareAndUpdate(
    scope: TrustedTenantScope,
    id: Identifier,
    expectedVersion: number,
    updater: (current: T) => T | Promise<T>
  ): Promise<T>;
}

/**
 * Tenant-bound view exposing repository CRUD/query operations without accepting any
 * caller-supplied `tenantId` argument on individual calls.
 */
export interface BoundTenantRepositoryView<T extends TenantBoundRecord> {
  readonly tenantId: Identifier;
  get(id: Identifier): Promise<T | undefined>;
  list(query?: TenantScopedPageQuery): Promise<TenantScopedPageResult<T>>;
  query(filter?: StorageFilterQuery<T>): Promise<TenantScopedPageResult<T>>;
  create(value: T): Promise<void>;
  update(value: T, expectedVersion: number): Promise<T>;
  compareAndUpdate(
    id: Identifier,
    expectedVersion: number,
    updater: (current: T) => T | Promise<T>
  ): Promise<T>;
  delete(id: Identifier, expectedVersion: number): Promise<void>;
}

export interface ManagedObjectMetadata extends ObjectMetadata {
  readonly revision: number;
}

export interface ManagedObjectGetResult extends ObjectGetResult {
  readonly metadata: ManagedObjectMetadata;
}

export interface ManagedObjectStoragePort extends ObjectStoragePort {
  put(scope: TrustedTenantScope, key: string, input: ObjectPutInput): Promise<ManagedObjectMetadata>;
  get(scope: TrustedTenantScope, key: string): Promise<ManagedObjectGetResult | undefined>;
  head(scope: TrustedTenantScope, key: string): Promise<ManagedObjectMetadata | undefined>;
  delete(scope: TrustedTenantScope, key: string): Promise<void>;
}

export interface TenantOutboxEventInput {
  readonly eventType: string;
  readonly aggregateType: string;
  readonly aggregateId: string;
  readonly correlationId: string;
  readonly payloadJson: string;
}

export interface ClaimedOutboxRecord extends OutboxRecord {
  readonly claimToken: string;
  readonly leaseExpiresAt: IsoTimestamp;
}

export interface ClaimActionOptions {
  readonly claimToken?: string;
}

/**
 * Model A tenant-scoped outbox contract: every append, claim, dispatch, and failure transition
 * requires a genuine `TrustedTenantScope` bound to the adapter's accepted authority.
 */
export interface ManagedOutboxPort {
  append(scope: TrustedTenantScope, event: TenantOutboxEventInput): Promise<OutboxRecord>;
  claimPending(scope: TrustedTenantScope, limit: number): Promise<ClaimedOutboxRecord[]>;
  markDispatched(
    scope: TrustedTenantScope,
    eventId: Identifier,
    options?: ClaimActionOptions
  ): Promise<void>;
  markFailed(
    scope: TrustedTenantScope,
    eventId: Identifier,
    reason: string,
    options?: { readonly retryable?: boolean; readonly claimToken?: string }
  ): Promise<void>;
}

export interface TenantQueueMessageInput<TPayload = unknown> {
  readonly topic: string;
  readonly payload: TPayload;
  readonly correlationId: string;
  readonly idempotencyKey?: string;
}

export interface ClaimedQueueMessage<TPayload = unknown> extends QueueMessage<TPayload> {
  readonly claimToken: string;
  readonly leaseExpiresAt: IsoTimestamp;
}

/**
 * Model A tenant-scoped queue contract: requires `TrustedTenantScope` for enqueue, claim, ack, nack.
 */
export interface ManagedQueuePort {
  readonly capabilities: PlatformStorageCapabilities;
  enqueue<TPayload>(
    scope: TrustedTenantScope,
    message: TenantQueueMessageInput<TPayload>
  ): Promise<QueueMessage<TPayload>>;
  claimPending<TPayload = unknown>(
    scope: TrustedTenantScope,
    topic: string,
    limit: number
  ): Promise<ClaimedQueueMessage<TPayload>[]>;
  ack(scope: TrustedTenantScope, messageId: Identifier, options?: ClaimActionOptions): Promise<void>;
  nack(
    scope: TrustedTenantScope,
    messageId: Identifier,
    requeue: boolean,
    reason?: string,
    options?: ClaimActionOptions
  ): Promise<void>;
}

/**
 * Model B privileged cross-tenant system worker ports, accessible strictly via `asSystemWorker`.
 */
export interface SystemOutboxWorkerPort {
  claimPending(limit: number): Promise<ClaimedOutboxRecord[]>;
  markDispatched(eventId: Identifier, options?: ClaimActionOptions): Promise<void>;
  markFailed(
    eventId: Identifier,
    reason: string,
    options?: { readonly retryable?: boolean; readonly claimToken?: string }
  ): Promise<void>;
}

export interface SystemQueueWorkerPort {
  readonly capabilities: PlatformStorageCapabilities;
  claimPending<TPayload = unknown>(topic: string, limit: number): Promise<ClaimedQueueMessage<TPayload>[]>;
  ack(messageId: Identifier, options?: ClaimActionOptions): Promise<void>;
  nack(
    messageId: Identifier,
    requeue: boolean,
    reason?: string,
    options?: ClaimActionOptions
  ): Promise<void>;
}

export interface SystemWorkerPorts {
  readonly outbox: SystemOutboxWorkerPort;
  readonly queue: SystemQueueWorkerPort;
}

export type AdapterLifecycleState = "uninitialized" | "ready" | "disposed";

export interface ManagedStorageAdapterOptions {
  readonly acceptedAuthority: TrustedTenantScopeAuthority;
  readonly acceptedSystemWorkerAuthority?: SystemWorkerAuthority;
  readonly claimLeaseTtlMs?: number;
  readonly nowProvider?: () => IsoTimestamp;
  readonly nowMsProvider?: () => number;
  readonly auditSink?: AuditSinkPort;
  readonly autoInitialize?: boolean;
}

export interface IdempotencyReservationWithTtl extends IdempotencyReservation {
  readonly ttlMs?: number;
}

export interface ExpiringIdempotencyStore extends IdempotencyStore {
  readonly capabilities: PlatformStorageCapabilities;
  reserveWithTtl(input: IdempotencyReservationWithTtl): ReturnType<IdempotencyStore["reserve"]>;
}

export interface StorageTransactionContext {
  readonly outbox: ManagedOutboxPort;
  readonly queue: ManagedQueuePort;
  readonly objects: ManagedObjectStoragePort;
  getRepository<T extends TenantBoundRecord>(collectionName: string): ManagedTenantRepository<T>;
  forTenant<T extends TenantBoundRecord>(
    collectionName: string,
    trustedScope: TrustedTenantScope
  ): BoundTenantRepositoryView<T>;
}

/**
 * Future-compatible storage adapter contract unifying tenant-scoped repositories,
 * transactions, idempotency, object storage, tenant-scoped & system-worker outbox/queue,
 * lifecycle control, and truthful capability discovery.
 */
export interface ManagedStorageAdapter extends StorageAdapter, TransactionManager {
  readonly capabilities: PlatformStorageCapabilities;
  readonly platformCapabilities: PlatformStorageCapabilities;
  readonly lifecycleState: AdapterLifecycleState;
  readonly idempotency: ExpiringIdempotencyStore;
  readonly objects: ManagedObjectStoragePort;
  readonly outbox: ManagedOutboxPort;
  readonly queue: ManagedQueuePort;
  initialize(): Promise<void>;
  dispose(): Promise<void>;
  runInTransaction<T>(operation: (tx?: StorageTransactionContext) => Promise<T>): Promise<T>;
  getRepository<T extends TenantBoundRecord>(collectionName: string): ManagedTenantRepository<T>;
  forTenant<T extends TenantBoundRecord>(
    collectionName: string,
    trustedScope: TrustedTenantScope
  ): BoundTenantRepositoryView<T>;
  asSystemWorker(handle: SystemWorkerHandle): SystemWorkerPorts;
}
