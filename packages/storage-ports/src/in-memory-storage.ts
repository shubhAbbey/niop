import { AsyncLocalStorage } from "node:async_hooks";
import crypto from "node:crypto";
import type { AuditEvent, AuditSinkPort, Identifier, IsoTimestamp } from "@niop/core-contracts";
import {
  beginSystemWorkerOperationAuth,
  isSealedSystemWorkerAuthority,
  isSealedTenantAuthority,
  resolveAuthoritativeSystemWorker,
  resolveAuthoritativeTenantScope,
  revalidateSystemWorkerInLock,
  type SystemWorkerOperationName,
} from "./authority-internals.js";
import {
  createEphemeralStorageCapabilities,
  type PlatformStorageCapabilities,
} from "./capabilities.js";
import { InMemoryManagedIdempotencyStore } from "./in-memory-idempotency.js";
import type {
  ObjectPutInput,
  OutboxRecord,
  QueueMessage,
  TenantScope,
  TenantScopedPageQuery,
  TenantScopedPageResult,
} from "./repository-ports.js";
import type {
  AdapterLifecycleState,
  BoundTenantRepositoryView,
  ClaimActionOptions,
  ClaimedOutboxRecord,
  ClaimedQueueMessage,
  ManagedObjectGetResult,
  ManagedObjectMetadata,
  ManagedObjectStoragePort,
  ManagedOutboxPort,
  ManagedQueuePort,
  ManagedStorageAdapter,
  ManagedStorageAdapterOptions,
  ManagedTenantRepository,
  StorageFilterQuery,
  StorageTransactionContext,
  SystemOutboxWorkerPort,
  SystemQueueWorkerPort,
  SystemWorkerAuthority,
  SystemWorkerHandle,
  SystemWorkerPorts,
  TenantBoundRecord,
  TenantOutboxEventInput,
  TenantQueueMessageInput,
  TrustedTenantScope,
  TrustedTenantScopeAuthority,
} from "./storage-contracts.js";
import {
  StorageError,
  clonePlainStorageValue,
  deepFreezeStorageValue,
  sanitizeStorageFailureMessage,
} from "./storage-errors.js";

function validateRecordIdentifier(
  id: unknown,
  errorCode: "validation_failed" = "validation_failed"
): string {
  if (typeof id !== "string" || !id.trim() || /[\r\n\0]/.test(id)) {
    throw new StorageError(errorCode, "invalid_record_id");
  }
  return id;
}

async function executeAuthorizedWorkerStorageOp<T>(input: {
  readonly hooks: Pick<
    StorageEngineHooks,
    "assertReady" | "acceptedSystemWorkerAuthority" | "withKeyLock" | "recordAuditBestEffort"
  >;
  readonly lockKey: string;
  readonly handle: SystemWorkerHandle;
  readonly requiredRole: "system_outbox_worker" | "system_queue_worker";
  readonly operation: SystemWorkerOperationName;
  readonly permission: string;
  readonly resourceType: "system_outbox_worker" | "system_queue_worker";
  readonly resourceId: Identifier;
  readonly resolveTargetTenantId: () => Identifier | undefined;
  readonly actionFn: (worker: { readonly workerId: Identifier; readonly correlationId: Identifier }) => Promise<T>;
}): Promise<T> {
  const { hooks } = input;
  hooks.assertReady();
  let authStage: Awaited<ReturnType<typeof beginSystemWorkerOperationAuth>>;
  try {
    authStage = await beginSystemWorkerOperationAuth(input.handle, {
      acceptedAuthority: hooks.acceptedSystemWorkerAuthority,
      requiredRole: input.requiredRole,
      operation: input.operation,
      permission: input.permission,
      resourceType: input.resourceType,
      resourceId: input.resourceId,
    });
  } catch (err) {
    const candidateTenantId = input.resolveTargetTenantId();
    const candidateActorId =
      typeof input.handle === "object" &&
      input.handle !== null &&
      typeof (input.handle as { workerId?: unknown }).workerId === "string"
        ? (input.handle as { workerId: string }).workerId
        : undefined;
    const candidateCorrId =
      typeof input.handle === "object" &&
      input.handle !== null &&
      typeof (input.handle as { correlationId?: unknown }).correlationId === "string" &&
      (input.handle as { correlationId: string }).correlationId.trim()
        ? (input.handle as { correlationId: string }).correlationId
        : `worker_denied_${crypto.randomUUID()}`;
    await hooks.recordAuditBestEffort({
      ...(candidateTenantId ? { tenantId: candidateTenantId } : {}),
      ...(candidateActorId ? { actorId: candidateActorId } : {}),
      action: "worker.authorization_denied",
      resourceType: input.resourceType,
      resourceId: input.resourceId,
      outcome: "denied",
      reasonCode: sanitizeStorageFailureMessage(
        err instanceof StorageError ? err.reason : "unauthorized_access"
      ),
      correlationId: candidateCorrId,
      metadataAllowlist: { operation: input.operation, permission: input.permission },
    });
    throw err;
  }

  return hooks.withKeyLock(input.lockKey, async () => {
    hooks.assertReady();
    let lockedWorker;
    try {
      lockedWorker = revalidateSystemWorkerInLock(input.handle, {
        acceptedAuthority: hooks.acceptedSystemWorkerAuthority,
        requiredRole: input.requiredRole,
        opEpoch: authStage.opEpoch,
        opAuthRev: authStage.opAuthRev,
        opIdentityRev: authStage.opIdentityRev,
        evalContext: authStage.evalContext,
      });
    } catch (err) {
      const candidateTenantId = input.resolveTargetTenantId() ?? authStage.tenantId;
      await hooks.recordAuditBestEffort({
        ...(candidateTenantId ? { tenantId: candidateTenantId } : {}),
        actorId: authStage.sealed.workerId,
        action: "worker.authorization_denied",
        resourceType: input.resourceType,
        resourceId: input.resourceId,
        outcome: "denied",
        reasonCode: sanitizeStorageFailureMessage(
          err instanceof StorageError ? err.reason : "stale_worker_authorization_revoked"
        ),
        correlationId: authStage.sealed.correlationId,
        metadataAllowlist: { operation: input.operation, permission: input.permission },
      });
      throw err;
    }
    return input.actionFn({
      workerId: lockedWorker.workerId,
      correlationId: lockedWorker.correlationId,
    });
  });
}

function normalizeLimit(limit: number | undefined): number {
  if (limit === undefined) {
    return 25;
  }
  if (!Number.isFinite(limit) || limit < 1) {
    throw new StorageError("invalid_query", "invalid_page_limit");
  }
  return Math.min(100, Math.trunc(limit));
}

function matchesFilter<T extends TenantBoundRecord>(
  record: T,
  filter?: StorageFilterQuery<T>
): boolean {
  if (!filter) {
    return true;
  }
  if (filter.ids !== undefined && !filter.ids.includes(record.id)) {
    return false;
  }
  if (filter.equals !== undefined) {
    const equalsMap = filter.equals as Record<string, unknown>;
    for (const k of Object.keys(equalsMap)) {
      if (k === "tenantId") {
        continue;
      }
      if ((record as Record<string, unknown>)[k] !== equalsMap[k]) {
        return false;
      }
    }
  }
  return true;
}

interface StoredObjectEntry {
  readonly metadata: ManagedObjectMetadata;
  readonly body: Uint8Array;
}

interface InternalClaimLease {
  readonly claimToken: string;
  readonly ownerId: Identifier;
  readonly tenantId: Identifier;
  readonly claimedAtMs: number;
  readonly expiresAtMs: number;
  readonly generation: number;
}

function isLeaseActive(lease: InternalClaimLease | undefined, nowMs: number): lease is InternalClaimLease {
  return lease !== undefined && nowMs < lease.expiresAtMs;
}

function verifyClaimLeaseOwnership(
  id: string,
  callerId: string,
  nowMs: number,
  liveLease: InternalClaimLease | undefined,
  claimTokenOpt: string | undefined,
  requiresExistingLease = false
): void {
  if (claimTokenOpt !== undefined) {
    if (typeof claimTokenOpt !== "string" || !claimTokenOpt.trim()) {
      throw new StorageError("validation_failed", "invalid_claim_token", id);
    }
    if (!liveLease || liveLease.claimToken !== claimTokenOpt) {
      throw new StorageError("conflict", "claim_token_invalid_or_uncommitted", id);
    }
    if (liveLease.ownerId !== callerId) {
      throw new StorageError("unauthorized_access", "claim_owned_by_different_actor", id);
    }
    if (nowMs >= liveLease.expiresAtMs) {
      throw new StorageError("conflict", "claim_lease_expired", id);
    }
    return;
  }
  if (liveLease !== undefined) {
    if (liveLease.ownerId !== callerId) {
      throw new StorageError("unauthorized_access", "claim_owned_by_different_actor", id);
    }
    if (nowMs >= liveLease.expiresAtMs) {
      throw new StorageError("conflict", "claim_lease_expired", id);
    }
  } else if (requiresExistingLease) {
    throw new StorageError("conflict", "active_claim_lease_required", id);
  }
}

interface StagedRepoMutation {
  readonly op: "put" | "delete";
  readonly baseVersion: number | null;
  readonly record?: TenantBoundRecord;
}

interface ObjectBaseSnapshot {
  readonly existed: boolean;
  readonly revisionSeq: number;
  readonly entry?: StoredObjectEntry;
}

interface StagedObjectMutation {
  readonly op: "put" | "delete";
  readonly baseExisted: boolean;
  readonly baseRevisionSeq: number;
  readonly nextRevision: number;
  readonly entry?: StoredObjectEntry;
}

interface OutboxBaseSnapshot {
  readonly record: OutboxRecord | null;
  readonly lease: InternalClaimLease | null;
  readonly claimGeneration: number;
}

interface StagedOutboxMutation {
  readonly op: "append" | "update";
  readonly expectedBaseStatus?: "pending" | "dispatched" | "failed";
  readonly expectedBaseAttempts?: number;
  readonly expectedBaseClaimGen?: number;
  readonly record: OutboxRecord;
  readonly leaseAction: "none" | "claim" | "release";
  readonly pendingLease?: InternalClaimLease;
}

interface QueueBaseSnapshot {
  readonly record: QueueMessage<unknown> | null;
  readonly lease: InternalClaimLease | null;
  readonly claimGeneration: number;
}

interface StagedQueueMutation {
  readonly op: "enqueue" | "update" | "delete";
  readonly expectedBaseAttempt?: number;
  readonly expectedBaseClaimGen?: number;
  readonly record?: QueueMessage<unknown>;
  readonly leaseAction: "none" | "claim" | "release";
  readonly pendingLease?: InternalClaimLease;
}

interface TransactionWorkspace {
  readonly repoStaged: Map<string, Map<string, StagedRepoMutation>>;
  readonly repoBaseCache: Map<string, Map<string, TenantBoundRecord | null>>;
  readonly objectStaged: Map<string, StagedObjectMutation>;
  readonly objectBaseCache: Map<string, ObjectBaseSnapshot>;
  readonly outboxStaged: Map<string, StagedOutboxMutation>;
  readonly outboxBaseCache: Map<string, OutboxBaseSnapshot>;
  readonly queueStaged: Map<string, StagedQueueMutation>;
  readonly queueBaseCache: Map<string, QueueBaseSnapshot>;
  readonly stagedAudits: Array<Omit<AuditEvent, "id" | "occurredAt">>;
}

interface StorageEngineHooks {
  readonly assertReady: () => void;
  readonly nowMsProvider: () => number;
  readonly nowProvider: () => IsoTimestamp;
  readonly claimLeaseTtlMs: number;
  readonly acceptedAuthority: TrustedTenantScopeAuthority;
  readonly acceptedSystemWorkerAuthority?: SystemWorkerAuthority;
  readonly withKeyLock: <R>(lockKey: string, fn: () => Promise<R> | R) => Promise<R>;
  readonly recordAuditBestEffort: (event: Omit<AuditEvent, "id" | "occurredAt">) => Promise<void>;
  readonly getCollectionMap: (name: string) => Map<string, TenantBoundRecord>;
  readonly objectsMap: Map<string, StoredObjectEntry>;
  readonly objectRevisionCounters: Map<string, number>;
  readonly outboxRecords: Map<string, OutboxRecord>;
  readonly outboxLeases: Map<string, InternalClaimLease>;
  readonly outboxClaimGenerations: Map<string, number>;
  readonly queueRecords: Map<string, QueueMessage<unknown>>;
  readonly queueLeases: Map<string, InternalClaimLease>;
  readonly queueClaimGenerations: Map<string, number>;
}

function getOrCreateInnerMap<V>(outer: Map<string, Map<string, V>>, key: string): Map<string, V> {
  let inner = outer.get(key);
  if (!inner) {
    inner = new Map<string, V>();
    outer.set(key, inner);
  }
  return inner;
}

/**
 * Process-local ephemeral tenant-scoped repository requiring WeakMap-sealed `TrustedTenantScope`
 * bound strictly to the adapter's accepted authority, with isolated transactional staging,
 * deep-cloned/frozen snapshots, optimistic concurrency (`expectedVersion`), per-record locks,
 * generic filtering, and atomic `compareAndUpdate`.
 */
export class InMemoryTenantRepository<T extends TenantBoundRecord>
  implements ManagedTenantRepository<T>
{
  readonly #collectionName: string;
  readonly #hooks: StorageEngineHooks;
  readonly #workspace?: TransactionWorkspace;

  constructor(params: {
    readonly collectionName: string;
    readonly hooks: StorageEngineHooks;
    readonly workspace?: TransactionWorkspace;
  }) {
    this.#collectionName = params.collectionName;
    this.#hooks = params.hooks;
    this.#workspace = params.workspace;
  }

  #resolveScope(scope: TenantScope): {
    readonly tenantId: Identifier;
    readonly actorId: Identifier;
    readonly correlationId: Identifier;
  } {
    return resolveAuthoritativeTenantScope(scope, {
      acceptedAuthority: this.#hooks.acceptedAuthority,
    });
  }

  #storageKey(tenantId: Identifier, id: Identifier): string {
    return `${tenantId}\0${id}`;
  }

  #recordLockKey(tenantId: Identifier, id: Identifier): string {
    return `repo\0${this.#collectionName}\0${tenantId}\0${id}`;
  }

  #readEffectiveRecord(tenantId: Identifier, id: Identifier): {
    readonly record: T | undefined;
    readonly baseVersion: number | null;
  } {
    const key = this.#storageKey(tenantId, id);
    const liveCol = this.#hooks.getCollectionMap(this.#collectionName);
    if (!this.#workspace) {
      const live = liveCol.get(key) as T | undefined;
      return {
        record: live && live.tenantId === tenantId ? live : undefined,
        baseVersion: live && live.tenantId === tenantId ? live.version : null,
      };
    }

    const stagedMap = getOrCreateInnerMap(this.#workspace.repoStaged, this.#collectionName);
    const staged = stagedMap.get(key);
    const baseMap = getOrCreateInnerMap(this.#workspace.repoBaseCache, this.#collectionName);
    if (!baseMap.has(key)) {
      const live = liveCol.get(key);
      baseMap.set(key, live && live.tenantId === tenantId ? clonePlainStorageValue(live) : null);
    }
    const base = baseMap.get(key) as T | null;
    const baseVersion = base ? base.version : null;

    if (staged) {
      return {
        record: staged.op === "delete" ? undefined : (staged.record as T | undefined),
        baseVersion: staged.baseVersion,
      };
    }
    return {
      record: base ?? undefined,
      baseVersion,
    };
  }

  async get(scope: TrustedTenantScope, id: Identifier): Promise<T | undefined> {
    this.#hooks.assertReady();
    const resolved = this.#resolveScope(scope);
    const validId = validateRecordIdentifier(id);
    const { record } = this.#readEffectiveRecord(resolved.tenantId, validId);
    if (!record || record.tenantId !== resolved.tenantId) {
      return undefined;
    }
    return deepFreezeStorageValue(clonePlainStorageValue(record));
  }

  async list(scope: TrustedTenantScope, query?: TenantScopedPageQuery): Promise<TenantScopedPageResult<T>> {
    return this.query(scope, query);
  }

  async query(scope: TrustedTenantScope, filter?: StorageFilterQuery<T>): Promise<TenantScopedPageResult<T>> {
    this.#hooks.assertReady();
    const resolved = this.#resolveScope(scope);
    if (filter?.equals !== undefined) {
      const equalsTenant = (filter.equals as Record<string, unknown>).tenantId;
      if (equalsTenant !== undefined && equalsTenant !== resolved.tenantId) {
        throw new StorageError("tenant_scope_mismatch", "cross_tenant_query_forbidden");
      }
    }

    const prefix = `${resolved.tenantId}\0`;
    const matched: T[] = [];
    const liveCol = this.#hooks.getCollectionMap(this.#collectionName);

    if (!this.#workspace) {
      for (const [k, row] of liveCol.entries()) {
        if (!k.startsWith(prefix) || row.tenantId !== resolved.tenantId) {
          continue;
        }
        if (matchesFilter(row as T, filter)) {
          matched.push(deepFreezeStorageValue(clonePlainStorageValue(row as T)));
        }
      }
    } else {
      const stagedMap = getOrCreateInnerMap(this.#workspace.repoStaged, this.#collectionName);
      const baseMap = getOrCreateInnerMap(this.#workspace.repoBaseCache, this.#collectionName);
      const candidateKeys = new Set<string>();
      for (const k of liveCol.keys()) {
        if (k.startsWith(prefix)) candidateKeys.add(k);
      }
      for (const k of baseMap.keys()) {
        if (k.startsWith(prefix)) candidateKeys.add(k);
      }
      for (const k of stagedMap.keys()) {
        if (k.startsWith(prefix)) candidateKeys.add(k);
      }
      for (const k of candidateKeys) {
        const id = k.slice(prefix.length);
        const { record } = this.#readEffectiveRecord(resolved.tenantId, id);
        if (!record || record.tenantId !== resolved.tenantId) {
          continue;
        }
        if (matchesFilter(record, filter)) {
          matched.push(deepFreezeStorageValue(clonePlainStorageValue(record)));
        }
      }
    }

    matched.sort((a, b) =>
      a.createdAt < b.createdAt ? -1 : a.createdAt > b.createdAt ? 1 : a.id.localeCompare(b.id)
    );

    const limit = normalizeLimit(filter?.limit);
    let startIndex = 0;
    if (filter?.cursor !== undefined) {
      if (typeof filter.cursor !== "string" || !filter.cursor.trim()) {
        throw new StorageError("invalid_query", "invalid_cursor");
      }
      const idx = matched.findIndex((item) => item.id === filter.cursor);
      startIndex = idx >= 0 ? idx + 1 : matched.length;
    }
    const items = matched.slice(startIndex, startIndex + limit);
    const hasMore = startIndex + limit < matched.length;
    const nextCursor = hasMore && items.length > 0 ? items[items.length - 1]!.id : undefined;
    return {
      items,
      ...(nextCursor !== undefined ? { nextCursor } : {}),
    };
  }

  async create(scope: TrustedTenantScope, value: T): Promise<void> {
    this.#hooks.assertReady();
    const resolved = this.#resolveScope(scope);
    const cloned = clonePlainStorageValue(value, { rejectSecrets: true });
    if (!cloned || typeof cloned !== "object") {
      throw new StorageError("validation_failed", "invalid_record_payload");
    }
    const id = validateRecordIdentifier(cloned.id);
    if (typeof cloned.tenantId !== "string" || cloned.tenantId !== resolved.tenantId) {
      throw new StorageError("tenant_scope_mismatch", "record_tenant_mismatch", id);
    }

    const executeCreate = async () => {
      this.#hooks.assertReady();
      const key = this.#storageKey(resolved.tenantId, id);
      const { record: existing, baseVersion } = this.#readEffectiveRecord(resolved.tenantId, id);
      if (existing) {
        throw new StorageError("duplicate_id", `duplicate_record_id:${id}`, id);
      }
      const now = this.#hooks.nowProvider();
      const normalized = deepFreezeStorageValue({
        ...cloned,
        id,
        tenantId: resolved.tenantId,
        version:
          typeof cloned.version === "number" && Number.isSafeInteger(cloned.version) && cloned.version >= 1
            ? cloned.version
            : 1,
        createdAt: typeof cloned.createdAt === "string" && cloned.createdAt.trim() ? cloned.createdAt : now,
        updatedAt: typeof cloned.updatedAt === "string" && cloned.updatedAt.trim() ? cloned.updatedAt : now,
      } as T);

      const auditPayload: Omit<AuditEvent, "id" | "occurredAt"> = {
        tenantId: resolved.tenantId,
        actorId: resolved.actorId,
        action: `storage.create:${this.#collectionName}`,
        resourceType: this.#collectionName,
        resourceId: id,
        outcome: "succeeded",
        correlationId: resolved.correlationId,
        metadataAllowlist: { version: normalized.version },
      };

      if (this.#workspace) {
        const stagedMap = getOrCreateInnerMap(this.#workspace.repoStaged, this.#collectionName);
        stagedMap.set(key, {
          op: "put",
          baseVersion,
          record: normalized,
        });
        this.#workspace.stagedAudits.push(auditPayload);
      } else {
        this.#hooks.getCollectionMap(this.#collectionName).set(key, normalized);
        await this.#hooks.recordAuditBestEffort(auditPayload);
      }
    };

    if (this.#workspace) {
      await executeCreate();
    } else {
      await this.#hooks.withKeyLock(this.#recordLockKey(resolved.tenantId, id), executeCreate);
    }
  }

  async update(scope: TrustedTenantScope, value: T, expectedVersion: number): Promise<T> {
    return this.compareAndUpdate(scope, validateRecordIdentifier(value?.id), expectedVersion, () => value);
  }

  async compareAndUpdate(
    scope: TrustedTenantScope,
    id: Identifier,
    expectedVersion: number,
    updater: (current: T) => T | Promise<T>
  ): Promise<T> {
    this.#hooks.assertReady();
    const resolved = this.#resolveScope(scope);
    const validId = validateRecordIdentifier(id);
    if (!Number.isSafeInteger(expectedVersion) || expectedVersion < 1) {
      throw new StorageError("validation_failed", "invalid_expected_version", validId);
    }

    const executeUpdate = async (): Promise<T> => {
      this.#hooks.assertReady();
      const key = this.#storageKey(resolved.tenantId, validId);
      const { record: current, baseVersion } = this.#readEffectiveRecord(resolved.tenantId, validId);
      if (!current || current.tenantId !== resolved.tenantId) {
        throw new StorageError("not_found", `record_not_found:${validId}`, validId);
      }
      if (current.version !== expectedVersion) {
        throw new StorageError("version_conflict", `version_conflict:${validId}`, validId);
      }

      const currentSnapshot = deepFreezeStorageValue(clonePlainStorageValue(current));
      const proposedRaw = await updater(currentSnapshot);
      const proposed = clonePlainStorageValue(proposedRaw, { rejectSecrets: true });
      if (!proposed || typeof proposed !== "object") {
        throw new StorageError("validation_failed", "invalid_record_payload", validId);
      }
      if (proposed.id !== validId) {
        throw new StorageError("validation_failed", "cannot_change_record_id", validId);
      }
      if (proposed.tenantId !== resolved.tenantId) {
        throw new StorageError("tenant_scope_mismatch", "cross_tenant_update_forbidden", validId);
      }

      const nextRecord = deepFreezeStorageValue({
        ...proposed,
        id: validId,
        tenantId: resolved.tenantId,
        createdAt: current.createdAt,
        version: expectedVersion + 1,
        updatedAt: this.#hooks.nowProvider(),
      } as T);

      const auditPayload: Omit<AuditEvent, "id" | "occurredAt"> = {
        tenantId: resolved.tenantId,
        actorId: resolved.actorId,
        action: `storage.update:${this.#collectionName}`,
        resourceType: this.#collectionName,
        resourceId: validId,
        outcome: "succeeded",
        correlationId: resolved.correlationId,
        metadataAllowlist: { version: nextRecord.version },
      };

      if (this.#workspace) {
        const stagedMap = getOrCreateInnerMap(this.#workspace.repoStaged, this.#collectionName);
        stagedMap.set(key, {
          op: "put",
          baseVersion,
          record: nextRecord,
        });
        this.#workspace.stagedAudits.push(auditPayload);
      } else {
        this.#hooks.getCollectionMap(this.#collectionName).set(key, nextRecord);
        await this.#hooks.recordAuditBestEffort(auditPayload);
      }
      return deepFreezeStorageValue(clonePlainStorageValue(nextRecord));
    };

    if (this.#workspace) {
      return executeUpdate();
    }
    return this.#hooks.withKeyLock(this.#recordLockKey(resolved.tenantId, validId), executeUpdate);
  }

  async delete(scope: TrustedTenantScope, id: Identifier, expectedVersion: number): Promise<void> {
    this.#hooks.assertReady();
    const resolved = this.#resolveScope(scope);
    const validId = validateRecordIdentifier(id);
    if (!Number.isSafeInteger(expectedVersion) || expectedVersion < 1) {
      throw new StorageError("validation_failed", "invalid_expected_version", validId);
    }

    const executeDelete = async (): Promise<void> => {
      this.#hooks.assertReady();
      const key = this.#storageKey(resolved.tenantId, validId);
      const { record: current, baseVersion } = this.#readEffectiveRecord(resolved.tenantId, validId);
      if (!current || current.tenantId !== resolved.tenantId) {
        throw new StorageError("not_found", `record_not_found:${validId}`, validId);
      }
      if (current.version !== expectedVersion) {
        throw new StorageError("version_conflict", `version_conflict:${validId}`, validId);
      }

      const auditPayload: Omit<AuditEvent, "id" | "occurredAt"> = {
        tenantId: resolved.tenantId,
        actorId: resolved.actorId,
        action: `storage.delete:${this.#collectionName}`,
        resourceType: this.#collectionName,
        resourceId: validId,
        outcome: "succeeded",
        correlationId: resolved.correlationId,
        metadataAllowlist: { deletedVersion: expectedVersion },
      };

      if (this.#workspace) {
        const stagedMap = getOrCreateInnerMap(this.#workspace.repoStaged, this.#collectionName);
        stagedMap.set(key, {
          op: "delete",
          baseVersion,
        });
        this.#workspace.stagedAudits.push(auditPayload);
      } else {
        this.#hooks.getCollectionMap(this.#collectionName).delete(key);
        await this.#hooks.recordAuditBestEffort(auditPayload);
      }
    };

    if (this.#workspace) {
      await executeDelete();
    } else {
      await this.#hooks.withKeyLock(this.#recordLockKey(resolved.tenantId, validId), executeDelete);
    }
  }
}

function allocateNextMonotonicRevision(current: number): number {
  if (!Number.isSafeInteger(current) || current < 0 || current >= Number.MAX_SAFE_INTEGER) {
    throw new StorageError("conflict", "object_revision_overflow");
  }
  return current + 1;
}

class InMemoryObjectStore implements ManagedObjectStoragePort {
  readonly #hooks: StorageEngineHooks;
  readonly #workspace?: TransactionWorkspace;

  constructor(hooks: StorageEngineHooks, workspace?: TransactionWorkspace) {
    this.#hooks = hooks;
    this.#workspace = workspace;
  }

  #readEffective(key: string): {
    readonly entry: StoredObjectEntry | undefined;
    readonly baseExisted: boolean;
    readonly baseRevisionSeq: number;
    readonly currentRevisionSeq: number;
  } {
    if (!this.#workspace) {
      const live = this.#hooks.objectsMap.get(key);
      const seq = this.#hooks.objectRevisionCounters.get(key) ?? 0;
      return {
        entry: live,
        baseExisted: live !== undefined,
        baseRevisionSeq: seq,
        currentRevisionSeq: seq,
      };
    }
    if (!this.#workspace.objectBaseCache.has(key)) {
      const live = this.#hooks.objectsMap.get(key);
      const seq = this.#hooks.objectRevisionCounters.get(key) ?? 0;
      this.#workspace.objectBaseCache.set(key, {
        existed: live !== undefined,
        revisionSeq: seq,
        ...(live
          ? {
              entry: {
                metadata: clonePlainStorageValue(live.metadata),
                body: new Uint8Array(live.body),
              },
            }
          : {}),
      });
    }
    const base = this.#workspace.objectBaseCache.get(key)!;
    const staged = this.#workspace.objectStaged.get(key);
    if (staged) {
      return {
        entry: staged.op === "delete" ? undefined : staged.entry,
        baseExisted: staged.baseExisted,
        baseRevisionSeq: staged.baseRevisionSeq,
        currentRevisionSeq: staged.nextRevision,
      };
    }
    return {
      entry: base.entry,
      baseExisted: base.existed,
      baseRevisionSeq: base.revisionSeq,
      currentRevisionSeq: base.revisionSeq,
    };
  }

  async put(scope: TenantScope, key: string, input: ObjectPutInput): Promise<ManagedObjectMetadata> {
    this.#hooks.assertReady();
    const resolved = resolveAuthoritativeTenantScope(scope, {
      acceptedAuthority: this.#hooks.acceptedAuthority,
    });
    const validKey = validateRecordIdentifier(key);
    if (
      !input ||
      typeof input.contentType !== "string" ||
      !input.contentType.trim() ||
      typeof input.contentSha256 !== "string" ||
      !input.contentSha256.trim() ||
      !(input.body instanceof Uint8Array)
    ) {
      throw new StorageError("validation_failed", "invalid_object_put_input", validKey);
    }
    const bodyCopy = new Uint8Array(input.body);
    const storageKey = `${resolved.tenantId}\0${validKey}`;

    const exec = async (): Promise<ManagedObjectMetadata> => {
      this.#hooks.assertReady();
      const { baseExisted, baseRevisionSeq, currentRevisionSeq } = this.#readEffective(storageKey);
      const nextRev = allocateNextMonotonicRevision(currentRevisionSeq);
      const metadata: ManagedObjectMetadata = deepFreezeStorageValue({
        ref: { tenantId: resolved.tenantId, key: validKey },
        contentType: input.contentType,
        sizeBytes: bodyCopy.byteLength,
        contentSha256: input.contentSha256,
        createdAt: this.#hooks.nowProvider(),
        revision: nextRev,
      });
      const entry: StoredObjectEntry = { metadata, body: bodyCopy };
      if (this.#workspace) {
        this.#workspace.objectStaged.set(storageKey, {
          op: "put",
          baseExisted,
          baseRevisionSeq,
          nextRevision: nextRev,
          entry,
        });
      } else {
        this.#hooks.objectRevisionCounters.set(storageKey, nextRev);
        this.#hooks.objectsMap.set(storageKey, entry);
      }
      return deepFreezeStorageValue(clonePlainStorageValue(metadata));
    };

    if (this.#workspace) {
      return exec();
    }
    return this.#hooks.withKeyLock(`obj\0${storageKey}`, exec);
  }

  async get(scope: TenantScope, key: string): Promise<ManagedObjectGetResult | undefined> {
    this.#hooks.assertReady();
    const resolved = resolveAuthoritativeTenantScope(scope, {
      acceptedAuthority: this.#hooks.acceptedAuthority,
    });
    const storageKey = `${resolved.tenantId}\0${validateRecordIdentifier(key)}`;
    const { entry } = this.#readEffective(storageKey);
    if (!entry || entry.metadata.ref.tenantId !== resolved.tenantId) {
      return undefined;
    }
    return {
      metadata: deepFreezeStorageValue(clonePlainStorageValue(entry.metadata)),
      body: new Uint8Array(entry.body),
    };
  }

  async head(scope: TenantScope, key: string): Promise<ManagedObjectMetadata | undefined> {
    this.#hooks.assertReady();
    const resolved = resolveAuthoritativeTenantScope(scope, {
      acceptedAuthority: this.#hooks.acceptedAuthority,
    });
    const storageKey = `${resolved.tenantId}\0${validateRecordIdentifier(key)}`;
    const { entry } = this.#readEffective(storageKey);
    if (!entry || entry.metadata.ref.tenantId !== resolved.tenantId) {
      return undefined;
    }
    return deepFreezeStorageValue(clonePlainStorageValue(entry.metadata));
  }

  async delete(scope: TenantScope, key: string): Promise<void> {
    this.#hooks.assertReady();
    const resolved = resolveAuthoritativeTenantScope(scope, {
      acceptedAuthority: this.#hooks.acceptedAuthority,
    });
    const validKey = validateRecordIdentifier(key);
    const storageKey = `${resolved.tenantId}\0${validKey}`;
    const exec = async () => {
      this.#hooks.assertReady();
      const { entry, baseExisted, baseRevisionSeq, currentRevisionSeq } =
        this.#readEffective(storageKey);
      const nextRev = allocateNextMonotonicRevision(currentRevisionSeq);
      if (this.#workspace) {
        this.#workspace.objectStaged.set(storageKey, {
          op: "delete",
          baseExisted,
          baseRevisionSeq,
          nextRevision: nextRev,
        });
      } else if (entry !== undefined) {
        this.#hooks.objectRevisionCounters.set(storageKey, nextRev);
        this.#hooks.objectsMap.delete(storageKey);
      }
    };
    if (this.#workspace) {
      await exec();
    } else {
      await this.#hooks.withKeyLock(`obj\0${storageKey}`, exec);
    }
  }
}

const OUTBOX_LOCK_KEY = "outbox\0__store__";
const QUEUE_LOCK_KEY = "queue\0__store__";

class InMemoryManagedOutboxStore implements ManagedOutboxPort {
  readonly #hooks: StorageEngineHooks;
  readonly #workspace?: TransactionWorkspace;

  constructor(hooks: StorageEngineHooks, workspace?: TransactionWorkspace) {
    this.#hooks = hooks;
    this.#workspace = workspace;
  }

  #getEffective(eventId: string): {
    readonly record: OutboxRecord | undefined;
    readonly base: OutboxBaseSnapshot;
    readonly lease: InternalClaimLease | undefined;
    readonly claimGeneration: number;
  } {
    if (!this.#workspace) {
      const live = this.#hooks.outboxRecords.get(eventId);
      const lease = this.#hooks.outboxLeases.get(eventId);
      const gen = this.#hooks.outboxClaimGenerations.get(eventId) ?? 0;
      return {
        record: live,
        base: { record: live ?? null, lease: lease ?? null, claimGeneration: gen },
        lease,
        claimGeneration: gen,
      };
    }
    if (!this.#workspace.outboxBaseCache.has(eventId)) {
      const live = this.#hooks.outboxRecords.get(eventId);
      const lease = this.#hooks.outboxLeases.get(eventId);
      const gen = this.#hooks.outboxClaimGenerations.get(eventId) ?? 0;
      this.#workspace.outboxBaseCache.set(eventId, {
        record: live ? clonePlainStorageValue(live) : null,
        lease: lease ? clonePlainStorageValue(lease) : null,
        claimGeneration: gen,
      });
    }
    const base = this.#workspace.outboxBaseCache.get(eventId)!;
    const staged = this.#workspace.outboxStaged.get(eventId);
    if (staged) {
      const lease =
        staged.leaseAction === "claim"
          ? staged.pendingLease
          : staged.leaseAction === "release"
            ? undefined
            : base.lease ?? undefined;
      return {
        record: staged.record,
        base,
        lease,
        claimGeneration: lease ? lease.generation : base.claimGeneration,
      };
    }
    return {
      record: base.record ?? undefined,
      base,
      lease: base.lease ?? undefined,
      claimGeneration: base.claimGeneration,
    };
  }

  async append(scope: TrustedTenantScope, event: TenantOutboxEventInput): Promise<OutboxRecord> {
    this.#hooks.assertReady();
    const resolved = resolveAuthoritativeTenantScope(scope, {
      acceptedAuthority: this.#hooks.acceptedAuthority,
    });
    const cloned = clonePlainStorageValue(event as unknown as Record<string, unknown>, {
      rejectSecrets: true,
    });
    if (!cloned || typeof cloned !== "object") {
      throw new StorageError("validation_failed", "invalid_outbox_event");
    }
    if (cloned.tenantId !== undefined && cloned.tenantId !== resolved.tenantId) {
      throw new StorageError("tenant_scope_mismatch", "outbox_tenant_override_forbidden");
    }
    if (
      typeof cloned.eventType !== "string" ||
      !cloned.eventType.trim() ||
      typeof cloned.aggregateType !== "string" ||
      !cloned.aggregateType.trim() ||
      typeof cloned.aggregateId !== "string" ||
      !cloned.aggregateId.trim() ||
      typeof cloned.correlationId !== "string" ||
      !cloned.correlationId.trim() ||
      typeof cloned.payloadJson !== "string"
    ) {
      throw new StorageError("validation_failed", "incomplete_outbox_event");
    }
    try {
      const parsed = JSON.parse(cloned.payloadJson) as unknown;
      clonePlainStorageValue(parsed, { rejectSecrets: true });
    } catch (err) {
      if (err instanceof StorageError) {
        throw err;
      }
    }

    const exec = async (): Promise<OutboxRecord> => {
      this.#hooks.assertReady();
      const record: OutboxRecord = deepFreezeStorageValue({
        tenantId: resolved.tenantId,
        eventType: cloned.eventType as string,
        aggregateType: cloned.aggregateType as string,
        aggregateId: cloned.aggregateId as string,
        correlationId: cloned.correlationId as string,
        payloadJson: cloned.payloadJson as string,
        id: `out_${crypto.randomUUID()}`,
        status: "pending",
        attempts: 0,
        createdAt: this.#hooks.nowProvider(),
      });
      const auditPayload: Omit<AuditEvent, "id" | "occurredAt"> = {
        tenantId: resolved.tenantId,
        actorId: resolved.actorId,
        action: "outbox.append",
        resourceType: "outbox_event",
        resourceId: record.id,
        outcome: "succeeded",
        correlationId: resolved.correlationId,
        metadataAllowlist: { eventType: record.eventType },
      };
      if (this.#workspace) {
        this.#workspace.outboxStaged.set(record.id, {
          op: "append",
          record,
          leaseAction: "none",
        });
        this.#workspace.stagedAudits.push(auditPayload);
      } else {
        this.#hooks.outboxRecords.set(record.id, record);
        await this.#hooks.recordAuditBestEffort(auditPayload);
      }
      return clonePlainStorageValue(record);
    };

    if (this.#workspace) {
      return exec();
    }
    return this.#hooks.withKeyLock(OUTBOX_LOCK_KEY, exec);
  }

  async claimPending(scope: TrustedTenantScope, limit: number): Promise<ClaimedOutboxRecord[]> {
    this.#hooks.assertReady();
    const resolved = resolveAuthoritativeTenantScope(scope, {
      acceptedAuthority: this.#hooks.acceptedAuthority,
    });
    const capped = normalizeLimit(limit);

    const exec = async (): Promise<ClaimedOutboxRecord[]> => {
      this.#hooks.assertReady();
      return this.#claimPendingInternal({
        tenantFilter: resolved.tenantId,
        actorId: resolved.actorId,
        correlationId: resolved.correlationId,
        limit: capped,
      });
    };

    if (this.#workspace) {
      return exec();
    }
    return this.#hooks.withKeyLock(OUTBOX_LOCK_KEY, exec);
  }

  async #claimPendingInternal(params: {
    readonly tenantFilter?: string;
    readonly actorId: string;
    readonly correlationId: string;
    readonly limit: number;
  }): Promise<ClaimedOutboxRecord[]> {
    const candidateIds = new Set<string>(this.#hooks.outboxRecords.keys());
    if (this.#workspace) {
      for (const k of this.#workspace.outboxStaged.keys()) {
        candidateIds.add(k);
      }
    }

    const nowMs = this.#hooks.nowMsProvider();
    const expiresAtMs = nowMs + this.#hooks.claimLeaseTtlMs;
    const leaseExpiresAt = new Date(expiresAtMs).toISOString();
    const claimed: ClaimedOutboxRecord[] = [];

    for (const id of candidateIds) {
      const { record, base, lease, claimGeneration } = this.#getEffective(id);
      if (!record || record.status !== "pending" || !record.tenantId || isLeaseActive(lease, nowMs)) {
        continue;
      }
      if (params.tenantFilter !== undefined && record.tenantId !== params.tenantFilter) {
        continue;
      }

      const nextGen = claimGeneration + 1;
      const claimToken = `outlease_${crypto.randomUUID()}`;
      const newLease: InternalClaimLease = deepFreezeStorageValue({
        claimToken,
        ownerId: params.actorId,
        tenantId: record.tenantId,
        claimedAtMs: nowMs,
        expiresAtMs,
        generation: nextGen,
      });

      if (this.#workspace) {
        const priorStaged = this.#workspace.outboxStaged.get(id);
        this.#workspace.outboxStaged.set(id, {
          op: base.record ? "update" : "append",
          ...(base.record
            ? {
                expectedBaseStatus: priorStaged?.expectedBaseStatus ?? base.record.status,
                expectedBaseAttempts: priorStaged?.expectedBaseAttempts ?? base.record.attempts,
                expectedBaseClaimGen: priorStaged?.expectedBaseClaimGen ?? base.claimGeneration,
              }
            : {}),
          record,
          leaseAction: "claim",
          pendingLease: newLease,
        });
      } else {
        this.#hooks.outboxClaimGenerations.set(id, nextGen);
        this.#hooks.outboxLeases.set(id, newLease);
      }

      claimed.push(
        deepFreezeStorageValue({
          ...clonePlainStorageValue(record),
          claimToken,
          leaseExpiresAt,
        })
      );
      if (claimed.length >= params.limit) {
        break;
      }
    }

    if (claimed.length > 0) {
      const auditPayload: Omit<AuditEvent, "id" | "occurredAt"> = {
        ...(params.tenantFilter ? { tenantId: params.tenantFilter } : {}),
        actorId: params.actorId,
        action: params.tenantFilter ? "outbox.claim_pending.tenant" : "outbox.claim_pending.worker",
        resourceType: "outbox_event",
        outcome: "succeeded",
        correlationId: params.correlationId,
        metadataAllowlist: { claimedCount: claimed.length },
      };
      if (this.#workspace) {
        this.#workspace.stagedAudits.push(auditPayload);
      } else {
        await this.#hooks.recordAuditBestEffort(auditPayload);
      }
    }
    return claimed;
  }

  async #markDispatchedInternal(
    eventId: string,
    actorId: string,
    correlationId: string,
    enforcedTenantId?: string,
    claimToken?: string
  ): Promise<void> {
    const validId = validateRecordIdentifier(eventId);
    const { record: rec, base, lease } = this.#getEffective(validId);
    if (!rec) {
      throw new StorageError("not_found", `outbox_event_not_found:${validId}`, validId);
    }
    if (enforcedTenantId !== undefined && rec.tenantId !== enforcedTenantId) {
      throw new StorageError("tenant_scope_mismatch", "cross_tenant_outbox_access_forbidden", validId);
    }
    if (rec.status !== "pending") {
      throw new StorageError("conflict", `invalid_outbox_transition:${rec.status}_to_dispatched`, validId);
    }

    const nowMs = this.#hooks.nowMsProvider();
    verifyClaimLeaseOwnership(validId, actorId, nowMs, lease, claimToken, false);

    const updated: OutboxRecord = deepFreezeStorageValue({
      ...rec,
      status: "dispatched",
      attempts: rec.attempts + 1,
      dispatchedAt: this.#hooks.nowProvider(),
    });
    const auditPayload: Omit<AuditEvent, "id" | "occurredAt"> = {
      ...(rec.tenantId ? { tenantId: rec.tenantId } : {}),
      actorId,
      action: enforcedTenantId ? "outbox.mark_dispatched.tenant" : "outbox.mark_dispatched.worker",
      resourceType: "outbox_event",
      resourceId: validId,
      outcome: "succeeded",
      correlationId,
      metadataAllowlist: { attempts: updated.attempts },
    };

    if (this.#workspace) {
      const priorStaged = this.#workspace.outboxStaged.get(validId);
      this.#workspace.outboxStaged.set(validId, {
        op: base.record ? "update" : "append",
        ...(base.record
          ? {
              expectedBaseStatus: priorStaged?.expectedBaseStatus ?? base.record.status,
              expectedBaseAttempts: priorStaged?.expectedBaseAttempts ?? base.record.attempts,
              expectedBaseClaimGen: priorStaged?.expectedBaseClaimGen ?? base.claimGeneration,
            }
          : {}),
        record: updated,
        leaseAction: "release",
      });
      this.#workspace.stagedAudits.push(auditPayload);
    } else {
      this.#hooks.outboxLeases.delete(validId);
      this.#hooks.outboxRecords.set(validId, updated);
      await this.#hooks.recordAuditBestEffort(auditPayload);
    }
  }

  async #markFailedInternal(
    eventId: string,
    reason: string,
    actorId: string,
    correlationId: string,
    options?: {
      readonly retryable?: boolean;
      readonly enforcedTenantId?: string;
      readonly claimToken?: string;
    }
  ): Promise<void> {
    const validId = validateRecordIdentifier(eventId);
    const { record: rec, base, lease } = this.#getEffective(validId);
    if (!rec) {
      throw new StorageError("not_found", `outbox_event_not_found:${validId}`, validId);
    }
    if (options?.enforcedTenantId !== undefined && rec.tenantId !== options.enforcedTenantId) {
      throw new StorageError("tenant_scope_mismatch", "cross_tenant_outbox_access_forbidden", validId);
    }
    if (rec.status !== "pending") {
      throw new StorageError("conflict", `invalid_outbox_transition:${rec.status}_to_failed`, validId);
    }

    const nowMs = this.#hooks.nowMsProvider();
    verifyClaimLeaseOwnership(validId, actorId, nowMs, lease, options?.claimToken, false);

    const sanitizedReason = sanitizeStorageFailureMessage(reason);
    const nextStatus = options?.retryable ? "pending" : "failed";
    const updated: OutboxRecord = deepFreezeStorageValue({
      ...rec,
      status: nextStatus,
      attempts: rec.attempts + 1,
    });
    const auditPayload: Omit<AuditEvent, "id" | "occurredAt"> = {
      ...(rec.tenantId ? { tenantId: rec.tenantId } : {}),
      actorId,
      action: options?.enforcedTenantId ? "outbox.mark_failed.tenant" : "outbox.mark_failed.worker",
      resourceType: "outbox_event",
      resourceId: validId,
      outcome: "failed",
      reasonCode: sanitizedReason,
      correlationId,
      metadataAllowlist: { attempts: updated.attempts, retryable: Boolean(options?.retryable) },
    };

    if (this.#workspace) {
      const priorStaged = this.#workspace.outboxStaged.get(validId);
      this.#workspace.outboxStaged.set(validId, {
        op: base.record ? "update" : "append",
        ...(base.record
          ? {
              expectedBaseStatus: priorStaged?.expectedBaseStatus ?? base.record.status,
              expectedBaseAttempts: priorStaged?.expectedBaseAttempts ?? base.record.attempts,
              expectedBaseClaimGen: priorStaged?.expectedBaseClaimGen ?? base.claimGeneration,
            }
          : {}),
        record: updated,
        leaseAction: "release",
      });
      this.#workspace.stagedAudits.push(auditPayload);
    } else {
      this.#hooks.outboxLeases.delete(validId);
      this.#hooks.outboxRecords.set(validId, updated);
      await this.#hooks.recordAuditBestEffort(auditPayload);
    }
  }

  async markDispatched(
    scope: TrustedTenantScope,
    eventId: Identifier,
    options?: ClaimActionOptions
  ): Promise<void> {
    this.#hooks.assertReady();
    const resolved = resolveAuthoritativeTenantScope(scope, {
      acceptedAuthority: this.#hooks.acceptedAuthority,
    });
    const exec = async () => {
      this.#hooks.assertReady();
      await this.#markDispatchedInternal(
        eventId,
        resolved.actorId,
        resolved.correlationId,
        resolved.tenantId,
        options?.claimToken
      );
    };
    if (this.#workspace) {
      await exec();
    } else {
      await this.#hooks.withKeyLock(OUTBOX_LOCK_KEY, exec);
    }
  }

  async markFailed(
    scope: TrustedTenantScope,
    eventId: Identifier,
    reason: string,
    options?: { readonly retryable?: boolean; readonly claimToken?: string }
  ): Promise<void> {
    this.#hooks.assertReady();
    const resolved = resolveAuthoritativeTenantScope(scope, {
      acceptedAuthority: this.#hooks.acceptedAuthority,
    });
    const exec = async () => {
      this.#hooks.assertReady();
      await this.#markFailedInternal(eventId, reason, resolved.actorId, resolved.correlationId, {
        retryable: options?.retryable,
        enforcedTenantId: resolved.tenantId,
        claimToken: options?.claimToken,
      });
    };
    if (this.#workspace) {
      await exec();
    } else {
      await this.#hooks.withKeyLock(OUTBOX_LOCK_KEY, exec);
    }
  }

  createSystemWorkerPort(handle: SystemWorkerHandle): SystemOutboxWorkerPort {
    const runAuthorizedWorkerOp = async <T>(
      operation: Extract<SystemWorkerOperationName, "outbox.claim" | "outbox.mark_dispatched" | "outbox.mark_failed">,
      permission: string,
      resourceId: Identifier,
      targetEventIdForTenantAudit: Identifier | undefined,
      actionFn: (worker: { readonly workerId: Identifier; readonly correlationId: Identifier }) => Promise<T>
    ): Promise<T> =>
      executeAuthorizedWorkerStorageOp({
        hooks: this.#hooks,
        lockKey: OUTBOX_LOCK_KEY,
        handle,
        requiredRole: "system_outbox_worker",
        operation,
        permission,
        resourceType: "system_outbox_worker",
        resourceId,
        resolveTargetTenantId: () =>
          targetEventIdForTenantAudit
            ? this.#hooks.outboxRecords.get(targetEventIdForTenantAudit)?.tenantId
            : undefined,
        actionFn,
      });

    return {
      claimPending: async (limit: number): Promise<ClaimedOutboxRecord[]> => {
        this.#hooks.assertReady();
        const capped = normalizeLimit(limit);
        const rawWorkerId =
          typeof handle === "object" &&
          handle !== null &&
          typeof (handle as { workerId?: unknown }).workerId === "string" &&
          (handle as { workerId: string }).workerId.trim()
            ? (handle as { workerId: string }).workerId
            : "unknown_worker";
        return runAuthorizedWorkerOp(
          "outbox.claim",
          "storage.outbox_worker.claim",
          rawWorkerId,
          undefined,
          async (worker) =>
            this.#claimPendingInternal({
              actorId: worker.workerId,
              correlationId: worker.correlationId,
              limit: capped,
            })
        );
      },
      markDispatched: async (eventId: Identifier, options?: ClaimActionOptions): Promise<void> => {
        this.#hooks.assertReady();
        const validEventId = validateRecordIdentifier(eventId);
        await runAuthorizedWorkerOp(
          "outbox.mark_dispatched",
          "storage.outbox_worker.mark_dispatched",
          validEventId,
          validEventId,
          async (worker) => {
            await this.#markDispatchedInternal(
              validEventId,
              worker.workerId,
              worker.correlationId,
              undefined,
              options?.claimToken
            );
          }
        );
      },
      markFailed: async (
        eventId: Identifier,
        reason: string,
        options?: { readonly retryable?: boolean; readonly claimToken?: string }
      ): Promise<void> => {
        this.#hooks.assertReady();
        const validEventId = validateRecordIdentifier(eventId);
        await runAuthorizedWorkerOp(
          "outbox.mark_failed",
          "storage.outbox_worker.mark_failed",
          validEventId,
          validEventId,
          async (worker) => {
            await this.#markFailedInternal(validEventId, reason, worker.workerId, worker.correlationId, {
              retryable: options?.retryable,
              claimToken: options?.claimToken,
            });
          }
        );
      },
    };
  }
}

class InMemoryManagedQueueAdapter implements ManagedQueuePort {
  readonly #capabilities: PlatformStorageCapabilities = createEphemeralStorageCapabilities({
    transactions: "none",
    atomicCompareAndSwap: false,
    queryFiltering: false,
  });

  get capabilities(): PlatformStorageCapabilities {
    return this.#capabilities;
  }

  readonly #hooks: StorageEngineHooks;
  readonly #workspace?: TransactionWorkspace;

  constructor(hooks: StorageEngineHooks, workspace?: TransactionWorkspace) {
    this.#hooks = hooks;
    this.#workspace = workspace;
  }

  #getEffective(messageId: string): {
    readonly record: QueueMessage<unknown> | undefined;
    readonly base: QueueBaseSnapshot;
    readonly lease: InternalClaimLease | undefined;
    readonly claimGeneration: number;
  } {
    if (!this.#workspace) {
      const live = this.#hooks.queueRecords.get(messageId);
      const lease = this.#hooks.queueLeases.get(messageId);
      const gen = this.#hooks.queueClaimGenerations.get(messageId) ?? 0;
      return {
        record: live,
        base: { record: live ?? null, lease: lease ?? null, claimGeneration: gen },
        lease,
        claimGeneration: gen,
      };
    }
    if (!this.#workspace.queueBaseCache.has(messageId)) {
      const live = this.#hooks.queueRecords.get(messageId);
      const lease = this.#hooks.queueLeases.get(messageId);
      const gen = this.#hooks.queueClaimGenerations.get(messageId) ?? 0;
      this.#workspace.queueBaseCache.set(messageId, {
        record: live ? clonePlainStorageValue(live) : null,
        lease: lease ? clonePlainStorageValue(lease) : null,
        claimGeneration: gen,
      });
    }
    const base = this.#workspace.queueBaseCache.get(messageId)!;
    const staged = this.#workspace.queueStaged.get(messageId);
    if (staged) {
      const lease =
        staged.leaseAction === "claim"
          ? staged.pendingLease
          : staged.leaseAction === "release"
            ? undefined
            : base.lease ?? undefined;
      return {
        record: staged.op === "delete" ? undefined : staged.record,
        base,
        lease,
        claimGeneration: lease ? lease.generation : base.claimGeneration,
      };
    }
    return {
      record: base.record ?? undefined,
      base,
      lease: base.lease ?? undefined,
      claimGeneration: base.claimGeneration,
    };
  }

  async enqueue<TPayload>(
    scope: TrustedTenantScope,
    message: TenantQueueMessageInput<TPayload>
  ): Promise<QueueMessage<TPayload>> {
    this.#hooks.assertReady();
    const resolved = resolveAuthoritativeTenantScope(scope, {
      acceptedAuthority: this.#hooks.acceptedAuthority,
    });
    const cloned = clonePlainStorageValue(message as unknown as Record<string, unknown>, {
      rejectSecrets: true,
    });
    if (!cloned || typeof cloned !== "object") {
      throw new StorageError("validation_failed", "invalid_queue_message");
    }
    if (cloned.tenantId !== undefined && cloned.tenantId !== resolved.tenantId) {
      throw new StorageError("tenant_scope_mismatch", "queue_tenant_override_forbidden");
    }
    if (
      typeof cloned.topic !== "string" ||
      !cloned.topic.trim() ||
      typeof cloned.correlationId !== "string" ||
      !cloned.correlationId.trim()
    ) {
      throw new StorageError("validation_failed", "invalid_queue_message_fields");
    }

    const exec = async (): Promise<QueueMessage<TPayload>> => {
      this.#hooks.assertReady();
      const record: QueueMessage<TPayload> = deepFreezeStorageValue({
        tenantId: resolved.tenantId,
        topic: cloned.topic as string,
        payload: cloned.payload as TPayload,
        correlationId: cloned.correlationId as string,
        ...(typeof cloned.idempotencyKey === "string"
          ? { idempotencyKey: cloned.idempotencyKey }
          : {}),
        messageId: `qmsg_${crypto.randomUUID()}`,
        attempt: 1,
        enqueuedAt: this.#hooks.nowProvider(),
      });
      const auditPayload: Omit<AuditEvent, "id" | "occurredAt"> = {
        tenantId: resolved.tenantId,
        actorId: resolved.actorId,
        action: "queue.enqueue",
        resourceType: "queue_message",
        resourceId: record.messageId,
        outcome: "succeeded",
        correlationId: resolved.correlationId,
        metadataAllowlist: { topic: record.topic },
      };
      if (this.#workspace) {
        this.#workspace.queueStaged.set(record.messageId, {
          op: "enqueue",
          record,
          leaseAction: "none",
        });
        this.#workspace.stagedAudits.push(auditPayload);
      } else {
        this.#hooks.queueRecords.set(record.messageId, record);
        await this.#hooks.recordAuditBestEffort(auditPayload);
      }
      return clonePlainStorageValue(record);
    };

    if (this.#workspace) {
      return exec();
    }
    return this.#hooks.withKeyLock(QUEUE_LOCK_KEY, exec);
  }

  async #claimInternal<TPayload = unknown>(params: {
    readonly topic: string;
    readonly limit: number;
    readonly tenantFilter?: string;
    readonly actorId: string;
    readonly correlationId: string;
  }): Promise<ClaimedQueueMessage<TPayload>[]> {
    const validTopic = validateRecordIdentifier(params.topic);
    const candidateIds = new Set<string>(this.#hooks.queueRecords.keys());
    if (this.#workspace) {
      for (const k of this.#workspace.queueStaged.keys()) {
        candidateIds.add(k);
      }
    }

    const nowMs = this.#hooks.nowMsProvider();
    const expiresAtMs = nowMs + this.#hooks.claimLeaseTtlMs;
    const leaseExpiresAt = new Date(expiresAtMs).toISOString();
    const claimed: ClaimedQueueMessage<TPayload>[] = [];

    for (const id of candidateIds) {
      const { record, base, lease, claimGeneration } = this.#getEffective(id);
      if (!record || record.topic !== validTopic || isLeaseActive(lease, nowMs)) {
        continue;
      }
      if (params.tenantFilter !== undefined && record.tenantId !== params.tenantFilter) {
        continue;
      }

      const nextGen = claimGeneration + 1;
      const claimToken = `qlease_${crypto.randomUUID()}`;
      const newLease: InternalClaimLease = deepFreezeStorageValue({
        claimToken,
        ownerId: params.actorId,
        tenantId: record.tenantId,
        claimedAtMs: nowMs,
        expiresAtMs,
        generation: nextGen,
      });

      if (this.#workspace) {
        const priorStaged = this.#workspace.queueStaged.get(id);
        this.#workspace.queueStaged.set(id, {
          op: base.record ? "update" : "enqueue",
          ...(base.record
            ? {
                expectedBaseAttempt: priorStaged?.expectedBaseAttempt ?? base.record.attempt,
                expectedBaseClaimGen: priorStaged?.expectedBaseClaimGen ?? base.claimGeneration,
              }
            : {}),
          record,
          leaseAction: "claim",
          pendingLease: newLease,
        });
      } else {
        this.#hooks.queueClaimGenerations.set(id, nextGen);
        this.#hooks.queueLeases.set(id, newLease);
      }

      claimed.push(
        deepFreezeStorageValue({
          ...clonePlainStorageValue(record as QueueMessage<TPayload>),
          claimToken,
          leaseExpiresAt,
        })
      );
      if (claimed.length >= params.limit) {
        break;
      }
    }

    if (claimed.length > 0) {
      const auditPayload: Omit<AuditEvent, "id" | "occurredAt"> = {
        ...(params.tenantFilter ? { tenantId: params.tenantFilter } : {}),
        actorId: params.actorId,
        action: params.tenantFilter ? "queue.claim_pending.tenant" : "queue.claim_pending.worker",
        resourceType: "queue_message",
        outcome: "succeeded",
        correlationId: params.correlationId,
        metadataAllowlist: { topic: validTopic, claimedCount: claimed.length },
      };
      if (this.#workspace) {
        this.#workspace.stagedAudits.push(auditPayload);
      } else {
        await this.#hooks.recordAuditBestEffort(auditPayload);
      }
    }
    return claimed;
  }

  async #ackInternal(
    messageId: string,
    actorId: string,
    correlationId: string,
    enforcedTenantId?: string,
    claimToken?: string
  ): Promise<void> {
    const valid = validateRecordIdentifier(messageId);
    const { record: existing, base, lease } = this.#getEffective(valid);
    if (!existing) {
      throw new StorageError("not_found", `queue_message_not_found:${valid}`, valid);
    }
    if (enforcedTenantId !== undefined && existing.tenantId !== enforcedTenantId) {
      throw new StorageError("tenant_scope_mismatch", "cross_tenant_queue_access_forbidden", valid);
    }

    const nowMs = this.#hooks.nowMsProvider();
    verifyClaimLeaseOwnership(valid, actorId, nowMs, lease, claimToken, false);

    const auditPayload: Omit<AuditEvent, "id" | "occurredAt"> = {
      tenantId: existing.tenantId,
      actorId,
      action: enforcedTenantId ? "queue.ack.tenant" : "queue.ack.worker",
      resourceType: "queue_message",
      resourceId: valid,
      outcome: "succeeded",
      correlationId,
      metadataAllowlist: { topic: existing.topic },
    };

    if (this.#workspace) {
      const priorStaged = this.#workspace.queueStaged.get(valid);
      this.#workspace.queueStaged.set(valid, {
        op: "delete",
        ...(base.record
          ? {
              expectedBaseAttempt: priorStaged?.expectedBaseAttempt ?? base.record.attempt,
              expectedBaseClaimGen: priorStaged?.expectedBaseClaimGen ?? base.claimGeneration,
            }
          : {}),
        leaseAction: "release",
      });
      this.#workspace.stagedAudits.push(auditPayload);
    } else {
      this.#hooks.queueLeases.delete(valid);
      this.#hooks.queueRecords.delete(valid);
      await this.#hooks.recordAuditBestEffort(auditPayload);
    }
  }

  async #nackInternal(
    messageId: string,
    requeue: boolean,
    actorId: string,
    correlationId: string,
    reason?: string,
    enforcedTenantId?: string,
    claimToken?: string
  ): Promise<void> {
    const valid = validateRecordIdentifier(messageId);
    const { record: existing, base, lease } = this.#getEffective(valid);
    if (!existing) {
      throw new StorageError("not_found", `queue_message_not_found:${valid}`, valid);
    }
    if (enforcedTenantId !== undefined && existing.tenantId !== enforcedTenantId) {
      throw new StorageError("tenant_scope_mismatch", "cross_tenant_queue_access_forbidden", valid);
    }

    const nowMs = this.#hooks.nowMsProvider();
    verifyClaimLeaseOwnership(valid, actorId, nowMs, lease, claimToken, false);

    const sanitizedReason = reason ? sanitizeStorageFailureMessage(reason) : undefined;
    const auditPayload: Omit<AuditEvent, "id" | "occurredAt"> = {
      tenantId: existing.tenantId,
      actorId,
      action: enforcedTenantId ? "queue.nack.tenant" : "queue.nack.worker",
      resourceType: "queue_message",
      resourceId: valid,
      outcome: "failed",
      ...(sanitizedReason ? { reasonCode: sanitizedReason } : {}),
      correlationId,
      metadataAllowlist: { topic: existing.topic, requeue },
    };

    if (!requeue) {
      if (this.#workspace) {
        const priorStaged = this.#workspace.queueStaged.get(valid);
        this.#workspace.queueStaged.set(valid, {
          op: "delete",
          ...(base.record
            ? {
                expectedBaseAttempt: priorStaged?.expectedBaseAttempt ?? base.record.attempt,
                expectedBaseClaimGen: priorStaged?.expectedBaseClaimGen ?? base.claimGeneration,
              }
            : {}),
          leaseAction: "release",
        });
        this.#workspace.stagedAudits.push(auditPayload);
      } else {
        this.#hooks.queueLeases.delete(valid);
        this.#hooks.queueRecords.delete(valid);
        await this.#hooks.recordAuditBestEffort(auditPayload);
      }
      return;
    }

    const updated: QueueMessage<unknown> = deepFreezeStorageValue({
      ...existing,
      attempt: existing.attempt + 1,
    });
    if (this.#workspace) {
      const priorStaged = this.#workspace.queueStaged.get(valid);
      this.#workspace.queueStaged.set(valid, {
        op: base.record ? "update" : "enqueue",
        ...(base.record
          ? {
              expectedBaseAttempt: priorStaged?.expectedBaseAttempt ?? base.record.attempt,
              expectedBaseClaimGen: priorStaged?.expectedBaseClaimGen ?? base.claimGeneration,
            }
          : {}),
        record: updated,
        leaseAction: "release",
      });
      this.#workspace.stagedAudits.push(auditPayload);
    } else {
      this.#hooks.queueLeases.delete(valid);
      this.#hooks.queueRecords.set(valid, updated);
      await this.#hooks.recordAuditBestEffort(auditPayload);
    }
  }

  async claimPending<TPayload = unknown>(
    scope: TrustedTenantScope,
    topic: string,
    limit: number
  ): Promise<ClaimedQueueMessage<TPayload>[]> {
    this.#hooks.assertReady();
    const resolved = resolveAuthoritativeTenantScope(scope, {
      acceptedAuthority: this.#hooks.acceptedAuthority,
    });
    const capped = normalizeLimit(limit);
    const exec = async () => {
      this.#hooks.assertReady();
      return this.#claimInternal<TPayload>({
        topic,
        limit: capped,
        tenantFilter: resolved.tenantId,
        actorId: resolved.actorId,
        correlationId: resolved.correlationId,
      });
    };
    if (this.#workspace) {
      return exec();
    }
    return this.#hooks.withKeyLock(QUEUE_LOCK_KEY, exec);
  }

  async ack(
    scope: TrustedTenantScope,
    messageId: Identifier,
    options?: ClaimActionOptions
  ): Promise<void> {
    this.#hooks.assertReady();
    const resolved = resolveAuthoritativeTenantScope(scope, {
      acceptedAuthority: this.#hooks.acceptedAuthority,
    });
    const exec = async () => {
      this.#hooks.assertReady();
      await this.#ackInternal(
        messageId,
        resolved.actorId,
        resolved.correlationId,
        resolved.tenantId,
        options?.claimToken
      );
    };
    if (this.#workspace) {
      await exec();
    } else {
      await this.#hooks.withKeyLock(QUEUE_LOCK_KEY, exec);
    }
  }

  async nack(
    scope: TrustedTenantScope,
    messageId: Identifier,
    requeue: boolean,
    reason?: string,
    options?: ClaimActionOptions
  ): Promise<void> {
    this.#hooks.assertReady();
    const resolved = resolveAuthoritativeTenantScope(scope, {
      acceptedAuthority: this.#hooks.acceptedAuthority,
    });
    const exec = async () => {
      this.#hooks.assertReady();
      await this.#nackInternal(
        messageId,
        requeue,
        resolved.actorId,
        resolved.correlationId,
        reason,
        resolved.tenantId,
        options?.claimToken
      );
    };
    if (this.#workspace) {
      await exec();
    } else {
      await this.#hooks.withKeyLock(QUEUE_LOCK_KEY, exec);
    }
  }

  createSystemWorkerPort(handle: SystemWorkerHandle): SystemQueueWorkerPort {
    const runAuthorizedWorkerOp = async <T>(
      operation: Extract<SystemWorkerOperationName, "queue.claim" | "queue.ack" | "queue.nack">,
      permission: string,
      resourceId: Identifier,
      targetMsgIdForTenantAudit: Identifier | undefined,
      actionFn: (worker: { readonly workerId: Identifier; readonly correlationId: Identifier }) => Promise<T>
    ): Promise<T> =>
      executeAuthorizedWorkerStorageOp({
        hooks: this.#hooks,
        lockKey: QUEUE_LOCK_KEY,
        handle,
        requiredRole: "system_queue_worker",
        operation,
        permission,
        resourceType: "system_queue_worker",
        resourceId,
        resolveTargetTenantId: () =>
          targetMsgIdForTenantAudit
            ? this.#hooks.queueRecords.get(targetMsgIdForTenantAudit)?.tenantId
            : undefined,
        actionFn,
      });

    return {
      capabilities: this.capabilities,
      claimPending: async <TPayload = unknown>(
        topic: string,
        limit: number
      ): Promise<ClaimedQueueMessage<TPayload>[]> => {
        this.#hooks.assertReady();
        const validTopic = validateRecordIdentifier(topic);
        const capped = normalizeLimit(limit);
        return runAuthorizedWorkerOp(
          "queue.claim",
          "storage.queue_worker.claim",
          validTopic,
          undefined,
          async (worker) =>
            this.#claimInternal<TPayload>({
              topic: validTopic,
              limit: capped,
              actorId: worker.workerId,
              correlationId: worker.correlationId,
            })
        );
      },
      ack: async (messageId: Identifier, options?: ClaimActionOptions): Promise<void> => {
        this.#hooks.assertReady();
        const validMessageId = validateRecordIdentifier(messageId);
        await runAuthorizedWorkerOp(
          "queue.ack",
          "storage.queue_worker.ack",
          validMessageId,
          validMessageId,
          async (worker) => {
            await this.#ackInternal(
              validMessageId,
              worker.workerId,
              worker.correlationId,
              undefined,
              options?.claimToken
            );
          }
        );
      },
      nack: async (
        messageId: Identifier,
        requeue: boolean,
        reason?: string,
        options?: ClaimActionOptions
      ): Promise<void> => {
        this.#hooks.assertReady();
        const validMessageId = validateRecordIdentifier(messageId);
        await runAuthorizedWorkerOp(
          "queue.nack",
          "storage.queue_worker.nack",
          validMessageId,
          validMessageId,
          async (worker) => {
            await this.#nackInternal(
              validMessageId,
              requeue,
              worker.workerId,
              worker.correlationId,
              reason,
              undefined,
              options?.claimToken
            );
          }
        );
      },
    };
  }
}

/**
 * Ephemeral in-memory `ManagedStorageAdapter` implementation under ADR-008 Option A & ADR-009.
 *
 * Cycle 2 Guarantees:
 * - Requires a genuine `acceptedAuthority` (`TrustedTenantScopeAuthority`) at construction.
 * - Requires explicit `acceptedSystemWorkerAuthority` whenever `asSystemWorker()` is invoked.
 * - Enforces isolated transactional staging, lexicographically sorted commit locking,
 *   atomic outbox/queue claim ownership with monotonic generations & lease expiry, and
 *   monotonic object revisions immune to timestamp collisions or delete/recreate ABA reuse.
 * - Process-local only (`durability: "ephemeral"`, `sharedAcrossInstances: false`).
 */
export class InMemoryStorageAdapter implements ManagedStorageAdapter {
  readonly #platformCapabilities: PlatformStorageCapabilities = createEphemeralStorageCapabilities();
  get platformCapabilities(): PlatformStorageCapabilities {
    return this.#platformCapabilities;
  }
  get capabilities(): PlatformStorageCapabilities {
    return this.#platformCapabilities;
  }

  readonly idempotency: InMemoryManagedIdempotencyStore;
  readonly objects: ManagedObjectStoragePort;
  readonly outbox: ManagedOutboxPort;
  readonly queue: ManagedQueuePort;
  readonly repositories: Readonly<Record<string, ManagedTenantRepository<TenantBoundRecord>>>;

  #lifecycleState: AdapterLifecycleState;
  readonly #collections = new Map<string, Map<string, TenantBoundRecord>>();
  readonly #objectsMap = new Map<string, StoredObjectEntry>();
  readonly #objectRevisionCounters = new Map<string, number>();
  readonly #outboxRecords = new Map<string, OutboxRecord>();
  readonly #outboxLeases = new Map<string, InternalClaimLease>();
  readonly #outboxClaimGenerations = new Map<string, number>();
  readonly #queueRecords = new Map<string, QueueMessage<unknown>>();
  readonly #queueLeases = new Map<string, InternalClaimLease>();
  readonly #queueClaimGenerations = new Map<string, number>();
  readonly #keyLocks = new Map<string, Promise<void>>();
  readonly #repoViews = new Map<string, ManagedTenantRepository<TenantBoundRecord>>();
  readonly #txLocalStorage = new AsyncLocalStorage<symbol>();
  readonly #adapterTxToken = Symbol("niop_storage_adapter_tx");
  readonly #nowMsProvider: () => number;
  readonly #nowProvider: () => IsoTimestamp;
  readonly #claimLeaseTtlMs: number;
  readonly #auditSink?: AuditSinkPort;
  readonly #acceptedAuthority: TrustedTenantScopeAuthority;
  readonly #acceptedSystemWorkerAuthority?: SystemWorkerAuthority;
  readonly #hooks: StorageEngineHooks;
  readonly #outboxStore: InMemoryManagedOutboxStore;
  readonly #queueAdapter: InMemoryManagedQueueAdapter;

  constructor(options: ManagedStorageAdapterOptions) {
    if (!options || !isSealedTenantAuthority(options.acceptedAuthority)) {
      throw new StorageError("invalid_tenant_context", "accepted_tenant_authority_required");
    }
    if (
      options.acceptedSystemWorkerAuthority !== undefined &&
      !isSealedSystemWorkerAuthority(options.acceptedSystemWorkerAuthority)
    ) {
      throw new StorageError("unauthorized_access", "invalid_system_worker_authority");
    }
    if (
      options.claimLeaseTtlMs !== undefined &&
      (!Number.isFinite(options.claimLeaseTtlMs) || options.claimLeaseTtlMs <= 0)
    ) {
      throw new StorageError("validation_failed", "invalid_claim_lease_ttl");
    }

    this.#nowMsProvider = options.nowMsProvider ?? (() => Date.now());
    this.#nowProvider = options.nowProvider ?? (() => new Date(this.#nowMsProvider()).toISOString());
    this.#claimLeaseTtlMs = Math.trunc(options.claimLeaseTtlMs ?? 30_000);
    this.#auditSink = options.auditSink;
    this.#acceptedAuthority = options.acceptedAuthority;
    this.#acceptedSystemWorkerAuthority = options.acceptedSystemWorkerAuthority;
    this.#lifecycleState = options.autoInitialize === false ? "uninitialized" : "ready";

    this.#hooks = {
      assertReady: () => this.#assertReady(),
      nowMsProvider: () => this.#nowMsProvider(),
      nowProvider: () => this.#nowProvider(),
      claimLeaseTtlMs: this.#claimLeaseTtlMs,
      acceptedAuthority: this.#acceptedAuthority,
      acceptedSystemWorkerAuthority: this.#acceptedSystemWorkerAuthority,
      withKeyLock: (k, fn) => this.#withKeyLock(k, fn),
      recordAuditBestEffort: (ev) => this.#recordAuditBestEffort(ev),
      getCollectionMap: (n) => this.#getCollectionMap(n),
      objectsMap: this.#objectsMap,
      objectRevisionCounters: this.#objectRevisionCounters,
      outboxRecords: this.#outboxRecords,
      outboxLeases: this.#outboxLeases,
      outboxClaimGenerations: this.#outboxClaimGenerations,
      queueRecords: this.#queueRecords,
      queueLeases: this.#queueLeases,
      queueClaimGenerations: this.#queueClaimGenerations,
    };

    this.idempotency = new InMemoryManagedIdempotencyStore(this.#nowMsProvider);
    this.objects = new InMemoryObjectStore(this.#hooks);
    this.#outboxStore = new InMemoryManagedOutboxStore(this.#hooks);
    this.#queueAdapter = new InMemoryManagedQueueAdapter(this.#hooks);
    this.outbox = this.#outboxStore;
    this.queue = this.#queueAdapter;

    this.repositories = new Proxy<Record<string, ManagedTenantRepository<TenantBoundRecord>>>(
      {},
      {
        get: (_target, prop) => {
          if (typeof prop !== "string" || !prop.trim()) {
            return undefined;
          }
          return this.getRepository(prop);
        },
      }
    );
  }

  get lifecycleState(): AdapterLifecycleState {
    return this.#lifecycleState;
  }

  #assertReady(): void {
    if (this.#lifecycleState === "uninitialized") {
      throw new StorageError("adapter_not_initialized", "storage_adapter_not_initialized");
    }
    if (this.#lifecycleState === "disposed") {
      throw new StorageError("adapter_disposed", "storage_adapter_disposed");
    }
  }

  async initialize(): Promise<void> {
    if (this.#lifecycleState === "disposed") {
      throw new StorageError("adapter_disposed", "cannot_reinitialize_disposed_adapter");
    }
    this.#lifecycleState = "ready";
  }

  async dispose(): Promise<void> {
    if (this.#lifecycleState === "disposed") {
      return;
    }
    this.#lifecycleState = "disposed";
    this.#collections.clear();
    this.#repoViews.clear();
    this.idempotency.dispose();
    this.#objectsMap.clear();
    this.#objectRevisionCounters.clear();
    this.#outboxRecords.clear();
    this.#outboxLeases.clear();
    this.#outboxClaimGenerations.clear();
    this.#queueRecords.clear();
    this.#queueLeases.clear();
    this.#queueClaimGenerations.clear();
  }

  async health(): Promise<{
    readonly healthy: boolean;
    readonly durability: "ephemeral" | "durable";
    readonly sharedAcrossInstances: boolean;
    readonly warning?: string;
  }> {
    return Object.freeze({
      healthy: this.#lifecycleState === "ready",
      durability: "ephemeral" as const,
      sharedAcrossInstances: false as const,
      warning:
        this.#lifecycleState === "ready"
          ? "ephemeral_in_memory_storage_process_local_only_lost_on_restart"
          : `adapter_state_${this.#lifecycleState}`,
    });
  }

  #getCollectionMap(name: string): Map<string, TenantBoundRecord> {
    const validName = validateRecordIdentifier(name);
    let col = this.#collections.get(validName);
    if (!col) {
      col = new Map<string, TenantBoundRecord>();
      this.#collections.set(validName, col);
    }
    return col;
  }

  async #withKeyLock<R>(lockKey: string, fn: () => Promise<R> | R): Promise<R> {
    const previous = this.#keyLocks.get(lockKey) ?? Promise.resolve();
    let release!: () => void;
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    const tail = previous.then(() => gate, () => gate);
    this.#keyLocks.set(lockKey, tail);
    await previous.catch(() => undefined);
    try {
      return await fn();
    } finally {
      release();
      if (this.#keyLocks.get(lockKey) === tail) {
        this.#keyLocks.delete(lockKey);
      }
    }
  }

  async #acquireSortedLocksAndCommit(
    lockKeys: readonly string[],
    idx: number,
    commitFn: () => void
  ): Promise<void> {
    if (idx >= lockKeys.length) {
      commitFn();
      return;
    }
    await this.#withKeyLock(lockKeys[idx]!, () =>
      this.#acquireSortedLocksAndCommit(lockKeys, idx + 1, commitFn)
    );
  }

  async #recordAuditBestEffort(event: Omit<AuditEvent, "id" | "occurredAt">): Promise<void> {
    if (!this.#auditSink) {
      return;
    }
    try {
      await this.#auditSink.record({
        id: `aud_sto_${crypto.randomUUID()}`,
        occurredAt: this.#nowProvider(),
        ...event,
      });
    } catch {
      // Best-effort storage audit never corrupts committed storage state
    }
  }

  getRepository<T extends TenantBoundRecord>(collectionName: string): ManagedTenantRepository<T> {
    const validName = validateRecordIdentifier(collectionName);
    const cached = this.#repoViews.get(validName);
    if (cached) {
      return cached as unknown as ManagedTenantRepository<T>;
    }
    const repo = new InMemoryTenantRepository<T>({
      collectionName: validName,
      hooks: this.#hooks,
    });
    this.#repoViews.set(validName, repo as unknown as ManagedTenantRepository<TenantBoundRecord>);
    return repo;
  }

  forTenant<T extends TenantBoundRecord>(
    collectionName: string,
    trustedScope: TrustedTenantScope
  ): BoundTenantRepositoryView<T> {
    this.#assertReady();
    const resolved = resolveAuthoritativeTenantScope(trustedScope, {
      acceptedAuthority: this.#acceptedAuthority,
    });
    const repo = this.getRepository<T>(collectionName);
    return Object.freeze({
      tenantId: resolved.tenantId,
      get: (id: Identifier) => repo.get(trustedScope, id),
      list: (query?: TenantScopedPageQuery) => repo.list(trustedScope, query),
      query: (filter?: StorageFilterQuery<T>) => repo.query(trustedScope, filter),
      create: (value: T) => repo.create(trustedScope, value),
      update: (value: T, expectedVersion: number) => repo.update(trustedScope, value, expectedVersion),
      compareAndUpdate: (id: Identifier, expectedVersion: number, updater: (current: T) => T | Promise<T>) =>
        repo.compareAndUpdate(trustedScope, id, expectedVersion, updater),
      delete: (id: Identifier, expectedVersion: number) => repo.delete(trustedScope, id, expectedVersion),
    });
  }

  asSystemWorker(handle: SystemWorkerHandle): SystemWorkerPorts {
    this.#assertReady();
    if (!this.#acceptedSystemWorkerAuthority) {
      throw new StorageError("unauthorized_access", "system_worker_authority_not_configured");
    }
    resolveAuthoritativeSystemWorker(handle, {
      acceptedAuthority: this.#acceptedSystemWorkerAuthority,
      requiredRole: ["system_outbox_worker", "system_queue_worker"],
    });
    return Object.freeze({
      outbox: this.#outboxStore.createSystemWorkerPort(handle),
      queue: this.#queueAdapter.createSystemWorkerPort(handle),
    });
  }

  async #commitWorkspace(ws: TransactionWorkspace): Promise<void> {
    const lockSet = new Set<string>();
    for (const [col, map] of ws.repoStaged.entries()) {
      for (const storageKey of map.keys()) {
        lockSet.add(`repo\0${col}\0${storageKey}`);
      }
    }
    for (const storageKey of ws.objectStaged.keys()) {
      lockSet.add(`obj\0${storageKey}`);
    }
    if (ws.outboxStaged.size > 0) {
      lockSet.add(OUTBOX_LOCK_KEY);
    }
    if (ws.queueStaged.size > 0) {
      lockSet.add(QUEUE_LOCK_KEY);
    }
    const sortedLocks = [...lockSet].sort();

    await this.#acquireSortedLocksAndCommit(sortedLocks, 0, () => {
      this.#assertReady();
      const nowMs = this.#nowMsProvider();

      // 1. Validate all repository preconditions
      for (const [col, map] of ws.repoStaged.entries()) {
        const liveCol = this.#getCollectionMap(col);
        for (const [k, staged] of map.entries()) {
          const cur = liveCol.get(k);
          if (staged.baseVersion === null) {
            if (cur !== undefined) {
              throw new StorageError("duplicate_id", `duplicate_record_id_on_commit:${cur.id}`, cur.id);
            }
          } else {
            if (!cur || cur.version !== staged.baseVersion) {
              throw new StorageError("version_conflict", "transaction_version_conflict");
            }
          }
        }
      }

      // 2. Validate object revisions (ABA-immune monotonic sequence + presence match)
      for (const [k, staged] of ws.objectStaged.entries()) {
        const cur = this.#objectsMap.get(k);
        const curSeq = this.#objectRevisionCounters.get(k) ?? 0;
        if ((cur !== undefined) !== staged.baseExisted || curSeq !== staged.baseRevisionSeq) {
          throw new StorageError("version_conflict", "transaction_object_conflict");
        }
      }

      // 3. Validate live outbox records AND claim-lease generations atomically
      for (const [id, staged] of ws.outboxStaged.entries()) {
        if (staged.op === "update") {
          const cur = this.#outboxRecords.get(id);
          const curGen = this.#outboxClaimGenerations.get(id) ?? 0;
          const curLease = this.#outboxLeases.get(id);
          if (
            !cur ||
            cur.status !== staged.expectedBaseStatus ||
            cur.attempts !== staged.expectedBaseAttempts
          ) {
            throw new StorageError("conflict", `transaction_outbox_conflict:${id}`, id);
          }
          if (
            staged.expectedBaseClaimGen !== undefined &&
            curGen !== staged.expectedBaseClaimGen
          ) {
            throw new StorageError("conflict", `transaction_outbox_claim_conflict:${id}`, id);
          }
          if (staged.leaseAction === "claim" && isLeaseActive(curLease, nowMs)) {
            throw new StorageError("conflict", `transaction_outbox_claim_active:${id}`, id);
          }
        }
      }

      // 4. Validate live queue records AND claim-lease generations atomically
      for (const [id, staged] of ws.queueStaged.entries()) {
        if (staged.op !== "enqueue") {
          const cur = this.#queueRecords.get(id);
          const curGen = this.#queueClaimGenerations.get(id) ?? 0;
          const curLease = this.#queueLeases.get(id);
          if (!cur || cur.attempt !== staged.expectedBaseAttempt) {
            throw new StorageError("conflict", `transaction_queue_conflict:${id}`, id);
          }
          if (
            staged.expectedBaseClaimGen !== undefined &&
            curGen !== staged.expectedBaseClaimGen
          ) {
            throw new StorageError("conflict", `transaction_queue_claim_conflict:${id}`, id);
          }
          if (staged.leaseAction === "claim" && isLeaseActive(curLease, nowMs)) {
            throw new StorageError("conflict", `transaction_queue_claim_active:${id}`, id);
          }
        }
      }

      // 5. Commit all mutations synchronously inside held lock set
      for (const [col, map] of ws.repoStaged.entries()) {
        const liveCol = this.#getCollectionMap(col);
        for (const [k, staged] of map.entries()) {
          if (staged.op === "delete") {
            liveCol.delete(k);
          } else if (staged.record) {
            liveCol.set(k, staged.record);
          }
        }
      }

      for (const [k, staged] of ws.objectStaged.entries()) {
        this.#objectRevisionCounters.set(k, staged.nextRevision);
        if (staged.op === "delete") {
          this.#objectsMap.delete(k);
        } else if (staged.entry) {
          this.#objectsMap.set(k, staged.entry);
        }
      }

      for (const [id, staged] of ws.outboxStaged.entries()) {
        this.#outboxRecords.set(id, staged.record);
        if (staged.leaseAction === "claim" && staged.pendingLease) {
          this.#outboxClaimGenerations.set(id, staged.pendingLease.generation);
          this.#outboxLeases.set(id, staged.pendingLease);
        } else if (staged.leaseAction === "release") {
          this.#outboxLeases.delete(id);
        }
      }

      for (const [id, staged] of ws.queueStaged.entries()) {
        if (staged.op === "delete") {
          this.#queueRecords.delete(id);
          this.#queueLeases.delete(id);
        } else if (staged.record) {
          this.#queueRecords.set(id, staged.record);
          if (staged.leaseAction === "claim" && staged.pendingLease) {
            this.#queueClaimGenerations.set(id, staged.pendingLease.generation);
            this.#queueLeases.set(id, staged.pendingLease);
          } else if (staged.leaseAction === "release") {
            this.#queueLeases.delete(id);
          }
        }
      }
    });

    for (const ev of ws.stagedAudits) {
      await this.#recordAuditBestEffort(ev);
    }
  }

  /**
   * Executes a multi-record / multi-collection transaction inside an isolated staging
   * workspace with atomic OCC commit validation (including outbox/queue claims and object
   * revisions) and deterministic nested-transaction rejection.
   */
  async runInTransaction<T>(operation: (tx?: StorageTransactionContext) => Promise<T>): Promise<T> {
    this.#assertReady();
    if (this.#txLocalStorage.getStore() === this.#adapterTxToken) {
      throw new StorageError("transaction_aborted", "nested_transaction_unsupported");
    }

    const ws: TransactionWorkspace = {
      repoStaged: new Map(),
      repoBaseCache: new Map(),
      objectStaged: new Map(),
      objectBaseCache: new Map(),
      outboxStaged: new Map(),
      outboxBaseCache: new Map(),
      queueStaged: new Map(),
      queueBaseCache: new Map(),
      stagedAudits: [],
    };

    const txOutbox = new InMemoryManagedOutboxStore(this.#hooks, ws);
    const txQueue = new InMemoryManagedQueueAdapter(this.#hooks, ws);
    const txObjects = new InMemoryObjectStore(this.#hooks, ws);

    const txGetRepository = <R extends TenantBoundRecord>(collectionName: string): ManagedTenantRepository<R> =>
      new InMemoryTenantRepository<R>({
        collectionName: validateRecordIdentifier(collectionName),
        hooks: this.#hooks,
        workspace: ws,
      });

    const txForTenant = <R extends TenantBoundRecord>(
      collectionName: string,
      trustedScope: TrustedTenantScope
    ): BoundTenantRepositoryView<R> => {
      this.#assertReady();
      const resolved = resolveAuthoritativeTenantScope(trustedScope, {
        acceptedAuthority: this.#acceptedAuthority,
      });
      const repo = txGetRepository<R>(collectionName);
      return Object.freeze({
        tenantId: resolved.tenantId,
        get: (id: Identifier) => repo.get(trustedScope, id),
        list: (query?: TenantScopedPageQuery) => repo.list(trustedScope, query),
        query: (filter?: StorageFilterQuery<R>) => repo.query(trustedScope, filter),
        create: (value: R) => repo.create(trustedScope, value),
        update: (value: R, expectedVersion: number) => repo.update(trustedScope, value, expectedVersion),
        compareAndUpdate: (id: Identifier, expectedVersion: number, updater: (current: R) => R | Promise<R>) =>
          repo.compareAndUpdate(trustedScope, id, expectedVersion, updater),
        delete: (id: Identifier, expectedVersion: number) => repo.delete(trustedScope, id, expectedVersion),
      });
    };

    const txContext: StorageTransactionContext = Object.freeze({
      outbox: txOutbox,
      queue: txQueue,
      objects: txObjects,
      getRepository: txGetRepository,
      forTenant: txForTenant,
    });

    const result = await this.#txLocalStorage.run(this.#adapterTxToken, () => operation(txContext));
    await this.#commitWorkspace(ws);
    return result;
  }
}
