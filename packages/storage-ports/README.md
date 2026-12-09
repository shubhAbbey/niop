# `@niop/storage-ports`

Product-agnostic persistence, object-storage, outbox, queue, transaction, and idempotency contracts under **ADR-008 Option A**.

## Ephemeral & Process-Local Boundaries
- `InMemoryKeyValueStore` explicitly declares `durability: "ephemeral"` and `sharedAcrossInstances: false`.
- In-memory state is lost on process restart and does not coordinate across multiple instances.
- Durable adapters (such as PostgreSQL or managed queues) belong in separate adapter packages and must pass the repository conformance suite before production use.

## Main Exports
- `KeyValueStore`, `InMemoryKeyValueStore`
- `StorageCapabilities`, `TenantScope`, `VersionedRecord`, `assertNonEmptyTenantScope`
- `TenantScopedRepository<T>`, `TransactionManager`, `IdempotencyStore`, `StorageAdapter`
- `ObjectStoragePort`, `OutboxStore`, `QueuePort`
