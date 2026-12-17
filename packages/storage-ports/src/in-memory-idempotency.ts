import {
  createEphemeralStorageCapabilities,
  type PlatformStorageCapabilities,
} from "./capabilities.js";
import type {
  IdempotencyLookupRecord,
  IdempotencyReservation,
  IdempotencyReserveResult,
} from "./repository-ports.js";
import type {
  ExpiringIdempotencyStore,
  IdempotencyReservationWithTtl,
} from "./storage-contracts.js";
import { StorageError, clonePlainStorageValue } from "./storage-errors.js";

interface StoredIdempotencyEntry extends IdempotencyLookupRecord {
  readonly expiresAtMs?: number;
}

/**
 * Process-local ephemeral `IdempotencyStore` & `ExpiringIdempotencyStore` under ADR-008 Option A.
 *
 * Guarantees (strictly single-process):
 * - Keys are scoped by `(tenantId, operationId, key)`.
 * - Serializes concurrent reservation/completion/failure transitions per scoped key.
 * - Rejects duplicate reuse with a different `inputDigest` (`"conflict"`).
 * - Preserves `"already_reserved"` while in progress and `"already_completed"` after completion.
 * - Allows safe re-reservation only after an explicitly `retryable: true` failure (unless expired).
 *
 * Limitations:
 * - State is strictly memory-resident; does not survive process exit/restart or span instances.
 */
export class InMemoryManagedIdempotencyStore implements ExpiringIdempotencyStore {
  readonly durability = "ephemeral" as const;
  readonly #capabilities: PlatformStorageCapabilities = createEphemeralStorageCapabilities({
    transactions: "single_record",
    atomicCompareAndSwap: false,
    queryFiltering: false,
    gracefulShutdown: true,
  });

  get capabilities(): PlatformStorageCapabilities {
    return this.#capabilities;
  }

  private readonly entries = new Map<string, StoredIdempotencyEntry>();
  private readonly locks = new Map<string, Promise<void>>();
  private readonly nowMsProvider: () => number;
  private disposed = false;

  constructor(nowMsProvider: () => number = () => Date.now()) {
    this.nowMsProvider = nowMsProvider;
  }

  private assertActive(): void {
    if (this.disposed) {
      throw new StorageError("adapter_disposed", "idempotency_store_disposed");
    }
  }

  private buildCompositeKey(tenantId: string, operationId: string, key: string): string {
    if (typeof tenantId !== "string" || !tenantId.trim()) {
      throw new StorageError("tenant_scope_required", "idempotency_tenant_required");
    }
    if (
      typeof operationId !== "string" ||
      !operationId.trim() ||
      typeof key !== "string" ||
      !key.trim()
    ) {
      throw new StorageError("validation_failed", "invalid_idempotency_scope");
    }
    return `${tenantId}\0${operationId}\0${key}`;
  }

  private async withKeyLock<T>(compositeKey: string, fn: () => Promise<T>): Promise<T> {
    const previous = this.locks.get(compositeKey) ?? Promise.resolve();
    let release!: () => void;
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    const tail = previous.then(() => gate, () => gate);
    this.locks.set(compositeKey, tail);
    await previous.catch(() => undefined);
    try {
      return await fn();
    } finally {
      release();
      if (this.locks.get(compositeKey) === tail) {
        this.locks.delete(compositeKey);
      }
    }
  }

  private isExpired(entry: StoredIdempotencyEntry, nowMs: number): boolean {
    return entry.expiresAtMs !== undefined && nowMs >= entry.expiresAtMs;
  }

  async reserve(input: IdempotencyReservation): Promise<IdempotencyReserveResult> {
    return this.reserveWithTtl(input);
  }

  async reserveWithTtl(input: IdempotencyReservationWithTtl): Promise<IdempotencyReserveResult> {
    this.assertActive();
    if (!input || typeof input.inputDigest !== "string" || !input.inputDigest.trim()) {
      throw new StorageError("validation_failed", "invalid_input_digest");
    }
    const composite = this.buildCompositeKey(input.tenantId, input.operationId, input.key);
    const ttlMs = input.ttlMs;
    if (ttlMs !== undefined && (!Number.isFinite(ttlMs) || ttlMs <= 0)) {
      throw new StorageError("validation_failed", "invalid_idempotency_ttl");
    }

    return this.withKeyLock(composite, async () => {
      this.assertActive();
      const nowMs = this.nowMsProvider();
      const nowIso = new Date(nowMs).toISOString();
      const existing = this.entries.get(composite);

      if (existing && this.isExpired(existing, nowMs)) {
        this.entries.delete(composite);
      }

      const active = this.entries.get(composite);
      if (!active) {
        this.entries.set(composite, {
          status: "reserved",
          inputDigest: input.inputDigest,
          updatedAt: nowIso,
          ...(ttlMs !== undefined ? { expiresAtMs: nowMs + ttlMs } : {}),
        });
        return "reserved";
      }

      if (active.inputDigest !== input.inputDigest) {
        return "conflict";
      }
      if (active.status === "completed") {
        return "already_completed";
      }
      if (active.status === "failed" && active.retryable === true) {
        this.entries.set(composite, {
          status: "reserved",
          inputDigest: input.inputDigest,
          updatedAt: nowIso,
          ...(ttlMs !== undefined
            ? { expiresAtMs: nowMs + ttlMs }
            : active.expiresAtMs !== undefined
              ? { expiresAtMs: active.expiresAtMs }
              : {}),
        });
        return "reserved";
      }
      if (active.status === "failed") {
        return "conflict";
      }
      return "already_reserved";
    });
  }

  async complete(input: IdempotencyReservation, resultRef: string): Promise<void> {
    this.assertActive();
    if (typeof resultRef !== "string") {
      throw new StorageError("validation_failed", "invalid_result_ref");
    }
    const composite = this.buildCompositeKey(input.tenantId, input.operationId, input.key);
    return this.withKeyLock(composite, async () => {
      this.assertActive();
      const nowMs = this.nowMsProvider();
      const existing = this.entries.get(composite);
      if (existing && !this.isExpired(existing, nowMs) && existing.inputDigest !== input.inputDigest) {
        throw new StorageError("idempotency_conflict", "idempotency_input_digest_mismatch");
      }
      this.entries.set(composite, {
        status: "completed",
        inputDigest: input.inputDigest,
        resultRef,
        updatedAt: new Date(nowMs).toISOString(),
        ...(existing?.expiresAtMs !== undefined ? { expiresAtMs: existing.expiresAtMs } : {}),
      });
    });
  }

  async fail(input: IdempotencyReservation, failureCode: string, retryable: boolean): Promise<void> {
    this.assertActive();
    const composite = this.buildCompositeKey(input.tenantId, input.operationId, input.key);
    return this.withKeyLock(composite, async () => {
      this.assertActive();
      const nowMs = this.nowMsProvider();
      const existing = this.entries.get(composite);
      if (existing && !this.isExpired(existing, nowMs) && existing.inputDigest !== input.inputDigest) {
        throw new StorageError("idempotency_conflict", "idempotency_input_digest_mismatch");
      }
      this.entries.set(composite, {
        status: "failed",
        inputDigest: input.inputDigest,
        failureCode,
        retryable,
        updatedAt: new Date(nowMs).toISOString(),
        ...(existing?.expiresAtMs !== undefined ? { expiresAtMs: existing.expiresAtMs } : {}),
      });
    });
  }

  async lookup(
    tenantId: string,
    operationId: string,
    key: string
  ): Promise<IdempotencyLookupRecord | undefined> {
    this.assertActive();
    if (!tenantId.trim() || !operationId.trim() || !key.trim()) {
      throw new StorageError("tenant_scope_required", "invalid_idempotency_lookup_scope");
    }
    const composite = `${tenantId}\0${operationId}\0${key}`;
    const entry = this.entries.get(composite);
    if (!entry) {
      return undefined;
    }
    if (this.isExpired(entry, this.nowMsProvider())) {
      this.entries.delete(composite);
      return undefined;
    }
    const clean: IdempotencyLookupRecord = {
      status: entry.status,
      inputDigest: entry.inputDigest,
      ...(entry.resultRef !== undefined ? { resultRef: entry.resultRef } : {}),
      ...(entry.failureCode !== undefined ? { failureCode: entry.failureCode } : {}),
      ...(entry.retryable !== undefined ? { retryable: entry.retryable } : {}),
      updatedAt: entry.updatedAt,
    };
    return Object.freeze(clonePlainStorageValue(clean));
  }

  dispose(): void {
    this.disposed = true;
    this.entries.clear();
  }
}
