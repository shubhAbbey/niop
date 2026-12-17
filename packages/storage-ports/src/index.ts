/**
 * Product-agnostic persistence ports. Implementations may use in-memory,
 * SQLite, PostgreSQL, DynamoDB or another suitable store. Business packages
 * must depend on these interfaces, never a concrete database client.
 */
import type { StorageCapabilities } from "./repository-ports.js";

export * from "./repository-ports.js";
export * from "./storage-errors.js";
export * from "./capabilities.js";
export * from "./storage-contracts.js";
export * from "./in-memory-idempotency.js";
export * from "./in-memory-storage.js";
export * from "./background-execution.js";

export interface KeyValueStore {
  readonly capabilities: StorageCapabilities;
  get<T>(namespace: string, key: string): Promise<T | undefined>;
  put<T>(namespace: string, key: string, value: T): Promise<void>;
  delete(namespace: string, key: string): Promise<void>;
}

export class InMemoryKeyValueStore implements KeyValueStore {
  readonly capabilities: StorageCapabilities = {
    durability: "ephemeral",
    sharedAcrossInstances: false,
    transactions: "none",
    atomicCompareAndSwap: false,
  };

  private readonly data = new Map<string, unknown>();

  private compositeKey(namespace: string, key: string): string {
    if (!namespace.trim()) {
      throw new Error("namespace_required");
    }
    if (!key.trim()) {
      throw new Error("key_required");
    }
    return `${namespace}:${key}`;
  }

  async get<T>(namespace: string, key: string): Promise<T | undefined> {
    return this.data.get(this.compositeKey(namespace, key)) as T | undefined;
  }

  async put<T>(namespace: string, key: string, value: T): Promise<void> {
    this.data.set(this.compositeKey(namespace, key), structuredClone(value));
  }

  async delete(namespace: string, key: string): Promise<void> {
    this.data.delete(this.compositeKey(namespace, key));
  }

  clear(): void {
    this.data.clear();
  }
}
