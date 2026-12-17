import type { StorageAdapter, StorageCapabilities } from "./repository-ports.js";
import { StorageError, computeCanonicalStorageDigest } from "./storage-errors.js";

/**
 * Extended storage capability descriptor exposing truthful guarantees and
 * process-local limitations (Workstreams C & G). Every mandatory field must be
 * explicitly declared; missing or contradictory declarations fail closed.
 */
export interface PlatformStorageCapabilities extends StorageCapabilities {
  readonly processLocal: boolean;
  readonly queryFiltering: boolean;
  readonly idempotency: boolean;
  readonly crossProcessCoordination: boolean;
  readonly distributedLocking: boolean;
  readonly backgroundExecution: boolean;
  readonly durableTaskScheduling: boolean;
  readonly taskCancellation: boolean;
  readonly gracefulShutdown: boolean;
  readonly processLocalGuaranteesOnly: boolean;
  readonly limitations: readonly string[];
}

/**
 * Capability matrix exposed by background execution adapters (Workstreams C, F & G).
 */
export interface BackgroundExecutionCapabilities {
  readonly durability: "ephemeral" | "durable";
  readonly processLocal: boolean;
  readonly sharedAcrossInstances: boolean;
  readonly durableTaskScheduling: boolean;
  readonly crossProcessCoordination: boolean;
  readonly distributedLocking: boolean;
  readonly processLocalGuaranteesOnly: boolean;
  readonly cancellationSupported: boolean;
  readonly gracefulShutdownSupported: boolean;
  readonly idempotentSubmissionSupported: boolean;
  readonly guaranteedDelivery: "best_effort_process_local" | "at_least_once" | "exactly_once";
  readonly limitations: readonly string[];
}

export const EPHEMERAL_STORAGE_LIMITATIONS: readonly string[] = Object.freeze([
  "in_memory_only_lost_on_process_exit_or_crash",
  "no_cross_process_or_multi_instance_visibility",
  "no_distributed_locking_or_cluster_coordination",
  "no_backup_restore_or_point_in_time_recovery",
]);

export const EPHEMERAL_BACKGROUND_LIMITATIONS: readonly string[] = Object.freeze([
  "pending_tasks_lost_on_process_exit_or_restart",
  "running_tasks_interrupted_on_crash_without_recovery",
  "no_distributed_worker_coordination_or_cluster_lock",
  "no_guaranteed_at_least_once_or_exactly_once_delivery",
  "retries_occur_only_within_single_living_process",
]);

type InvariantEphemeralStorageKey =
  | "durability"
  | "processLocal"
  | "sharedAcrossInstances"
  | "crossProcessCoordination"
  | "distributedLocking"
  | "durableTaskScheduling"
  | "processLocalGuaranteesOnly"
  | "limitations";

export type ConfigurableEphemeralStorageCapabilities = Partial<
  Omit<PlatformStorageCapabilities, InvariantEphemeralStorageKey>
> & {
  readonly extraLimitations?: readonly string[];
};

type InvariantEphemeralBackgroundKey =
  | "durability"
  | "processLocal"
  | "sharedAcrossInstances"
  | "durableTaskScheduling"
  | "crossProcessCoordination"
  | "distributedLocking"
  | "processLocalGuaranteesOnly"
  | "guaranteedDelivery"
  | "limitations";

export type ConfigurableEphemeralBackgroundCapabilities = Partial<
  Omit<BackgroundExecutionCapabilities, InvariantEphemeralBackgroundKey>
> & {
  readonly extraLimitations?: readonly string[];
};

const STORAGE_INVARIANT_KEYS: readonly string[] = [
  "durability",
  "processLocal",
  "sharedAcrossInstances",
  "crossProcessCoordination",
  "distributedLocking",
  "durableTaskScheduling",
  "processLocalGuaranteesOnly",
  "limitations",
];

const BACKGROUND_INVARIANT_KEYS: readonly string[] = [
  "durability",
  "processLocal",
  "sharedAcrossInstances",
  "durableTaskScheduling",
  "crossProcessCoordination",
  "distributedLocking",
  "processLocalGuaranteesOnly",
  "guaranteedDelivery",
  "limitations",
];

function validateOverridesObject(
  overrides: unknown,
  invariantKeys: readonly string[]
): Record<string, unknown> {
  if (overrides === undefined) {
    return {};
  }
  if (typeof overrides !== "object" || overrides === null || Array.isArray(overrides)) {
    throw new StorageError("unsupported_capability", "invalid_capability_overrides");
  }
  const proto = Object.getPrototypeOf(overrides);
  if (proto !== Object.prototype && proto !== null) {
    throw new StorageError("unsupported_capability", "non_plain_capability_overrides");
  }
  let keys: Array<string | symbol>;
  try {
    keys = Reflect.ownKeys(overrides);
  } catch {
    throw new StorageError("unsupported_capability", "uninspectable_capability_overrides");
  }
  const copy: Record<string, unknown> = {};
  for (const key of keys) {
    if (typeof key === "symbol") {
      throw new StorageError("unsupported_capability", "symbol_capability_override_forbidden");
    }
    const desc = Reflect.getOwnPropertyDescriptor(overrides, key);
    if (!desc || !("value" in desc) || desc.get || desc.set) {
      throw new StorageError("unsupported_capability", `accessor_capability_override_forbidden:${key}`);
    }
    if (invariantKeys.includes(key)) {
      throw new StorageError(
        "unsupported_capability",
        `cannot_override_invariant_ephemeral_capability:${key}`
      );
    }
    copy[key] = desc.value;
  }
  return copy;
}

function mergeExtraLimitations(
  base: readonly string[],
  extra: unknown
): readonly string[] {
  if (extra === undefined) {
    return Object.freeze([...base]);
  }
  if (!Array.isArray(extra) || !extra.every((x) => typeof x === "string" && x.trim().length > 0)) {
    throw new StorageError("unsupported_capability", "invalid_extra_limitations");
  }
  return Object.freeze([...base, ...extra]);
}

function readPlainCapabilityData(raw: unknown, label: string): Record<string, unknown> {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
    throw new StorageError("unsupported_capability", `${label}_missing_or_invalid`);
  }
  const proto = Object.getPrototypeOf(raw);
  if (proto !== Object.prototype && proto !== null) {
    throw new StorageError("unsupported_capability", `${label}_non_plain_prototype`);
  }
  let keys: Array<string | symbol>;
  try {
    keys = Reflect.ownKeys(raw);
  } catch {
    throw new StorageError("unsupported_capability", `${label}_uninspectable`);
  }
  const out: Record<string, unknown> = {};
  for (const k of keys) {
    if (typeof k === "symbol") {
      throw new StorageError("unsupported_capability", `${label}_symbol_key_forbidden`);
    }
    const desc = Reflect.getOwnPropertyDescriptor(raw, k);
    if (!desc || !("value" in desc) || desc.get || desc.set) {
      throw new StorageError("unsupported_capability", `${label}_accessor_forbidden:${k}`);
    }
    out[k] = desc.value;
  }
  return out;
}

export function createEphemeralStorageCapabilities(
  overrides: ConfigurableEphemeralStorageCapabilities = {}
): PlatformStorageCapabilities {
  const safe = validateOverridesObject(overrides, STORAGE_INVARIANT_KEYS);
  const limitations = mergeExtraLimitations(EPHEMERAL_STORAGE_LIMITATIONS, safe.extraLimitations);

  const transactions = safe.transactions ?? "multi_record";
  if (transactions !== "none" && transactions !== "single_record" && transactions !== "multi_record") {
    throw new StorageError("unsupported_capability", "invalid_transactions_capability");
  }
  const boolOrDefault = (val: unknown, fallback: boolean, field: string): boolean => {
    if (val === undefined) {
      return fallback;
    }
    if (typeof val !== "boolean") {
      throw new StorageError("unsupported_capability", `invalid_boolean_capability:${field}`);
    }
    return val;
  };

  return Object.freeze({
    durability: "ephemeral" as const,
    sharedAcrossInstances: false as const,
    transactions,
    atomicCompareAndSwap: boolOrDefault(safe.atomicCompareAndSwap, true, "atomicCompareAndSwap"),
    processLocal: true as const,
    queryFiltering: boolOrDefault(safe.queryFiltering, true, "queryFiltering"),
    idempotency: boolOrDefault(safe.idempotency, true, "idempotency"),
    crossProcessCoordination: false as const,
    distributedLocking: false as const,
    backgroundExecution: boolOrDefault(safe.backgroundExecution, false, "backgroundExecution"),
    durableTaskScheduling: false as const,
    taskCancellation: boolOrDefault(safe.taskCancellation, false, "taskCancellation"),
    gracefulShutdown: boolOrDefault(safe.gracefulShutdown, true, "gracefulShutdown"),
    processLocalGuaranteesOnly: true as const,
    limitations,
  });
}

export function createEphemeralBackgroundCapabilities(
  overrides: ConfigurableEphemeralBackgroundCapabilities = {}
): BackgroundExecutionCapabilities {
  const safe = validateOverridesObject(overrides, BACKGROUND_INVARIANT_KEYS);
  const limitations = mergeExtraLimitations(EPHEMERAL_BACKGROUND_LIMITATIONS, safe.extraLimitations);

  const boolOrDefault = (val: unknown, fallback: boolean, field: string): boolean => {
    if (val === undefined) {
      return fallback;
    }
    if (typeof val !== "boolean") {
      throw new StorageError("unsupported_capability", `invalid_boolean_capability:${field}`);
    }
    return val;
  };

  return Object.freeze({
    durability: "ephemeral" as const,
    processLocal: true as const,
    sharedAcrossInstances: false as const,
    durableTaskScheduling: false as const,
    crossProcessCoordination: false as const,
    distributedLocking: false as const,
    processLocalGuaranteesOnly: true as const,
    cancellationSupported: boolOrDefault(safe.cancellationSupported, true, "cancellationSupported"),
    gracefulShutdownSupported: boolOrDefault(
      safe.gracefulShutdownSupported,
      true,
      "gracefulShutdownSupported"
    ),
    idempotentSubmissionSupported: boolOrDefault(
      safe.idempotentSubmissionSupported,
      true,
      "idempotentSubmissionSupported"
    ),
    guaranteedDelivery: "best_effort_process_local" as const,
    limitations,
  });
}

const REQUIRED_STORAGE_BOOLEAN_FIELDS: readonly (keyof PlatformStorageCapabilities)[] = [
  "sharedAcrossInstances",
  "atomicCompareAndSwap",
  "processLocal",
  "queryFiltering",
  "idempotency",
  "crossProcessCoordination",
  "distributedLocking",
  "backgroundExecution",
  "durableTaskScheduling",
  "taskCancellation",
  "gracefulShutdown",
  "processLocalGuaranteesOnly",
];

/**
 * Validates every mandatory field of `PlatformStorageCapabilities` (no missing defaults)
 * and rejects inconsistent ephemeral/distributed combinations. Returns a freshly frozen snapshot.
 */
export function validateAndSnapshotStorageCapabilities(
  rawCapabilities: unknown
): PlatformStorageCapabilities {
  const data = readPlainCapabilityData(rawCapabilities, "storage_capabilities");
  if (data.durability !== "ephemeral" && data.durability !== "durable") {
    throw new StorageError("unsupported_capability", "invalid_or_missing_durability_capability");
  }
  if (
    data.transactions !== "none" &&
    data.transactions !== "single_record" &&
    data.transactions !== "multi_record"
  ) {
    throw new StorageError("unsupported_capability", "missing_or_invalid_transactions_capability");
  }
  for (const field of REQUIRED_STORAGE_BOOLEAN_FIELDS) {
    if (typeof data[field] !== "boolean") {
      throw new StorageError("unsupported_capability", `missing_or_invalid_capability:${field}`);
    }
  }
  if (
    !Array.isArray(data.limitations) ||
    !data.limitations.every((x) => typeof x === "string" && x.trim().length > 0)
  ) {
    throw new StorageError("unsupported_capability", "missing_or_invalid_storage_limitations");
  }

  if (data.durability === "ephemeral" || data.processLocal === true) {
    if (
      data.durability !== "ephemeral" ||
      data.processLocal !== true ||
      data.sharedAcrossInstances !== false ||
      data.crossProcessCoordination !== false ||
      data.distributedLocking !== false ||
      data.durableTaskScheduling !== false ||
      data.processLocalGuaranteesOnly !== true
    ) {
      throw new StorageError("unsupported_capability", "inconsistent_ephemeral_storage_capabilities");
    }
  }

  const snapshot: PlatformStorageCapabilities = Object.freeze({
    durability: data.durability,
    sharedAcrossInstances: data.sharedAcrossInstances as boolean,
    transactions: data.transactions,
    atomicCompareAndSwap: data.atomicCompareAndSwap as boolean,
    processLocal: data.processLocal as boolean,
    queryFiltering: data.queryFiltering as boolean,
    idempotency: data.idempotency as boolean,
    crossProcessCoordination: data.crossProcessCoordination as boolean,
    distributedLocking: data.distributedLocking as boolean,
    backgroundExecution: data.backgroundExecution as boolean,
    durableTaskScheduling: data.durableTaskScheduling as boolean,
    taskCancellation: data.taskCancellation as boolean,
    gracefulShutdown: data.gracefulShutdown as boolean,
    processLocalGuaranteesOnly: data.processLocalGuaranteesOnly as boolean,
    limitations: Object.freeze([...(data.limitations as string[])]),
  });

  return snapshot;
}

const REQUIRED_BACKGROUND_BOOLEAN_FIELDS: readonly (keyof BackgroundExecutionCapabilities)[] = [
  "processLocal",
  "sharedAcrossInstances",
  "durableTaskScheduling",
  "crossProcessCoordination",
  "distributedLocking",
  "processLocalGuaranteesOnly",
  "cancellationSupported",
  "gracefulShutdownSupported",
  "idempotentSubmissionSupported",
];

/**
 * Validates every mandatory field of `BackgroundExecutionCapabilities` and returns a fresh
 * immutable snapshot. Rejects missing, contradictory, accessor-based, or non-plain descriptors.
 */
export function validateAndSnapshotBackgroundCapabilities(
  rawCapabilities: unknown
): BackgroundExecutionCapabilities {
  const data = readPlainCapabilityData(rawCapabilities, "background_capabilities");
  if (data.durability !== "ephemeral" && data.durability !== "durable") {
    throw new StorageError("unsupported_capability", "invalid_or_missing_background_durability");
  }
  for (const field of REQUIRED_BACKGROUND_BOOLEAN_FIELDS) {
    if (typeof data[field] !== "boolean") {
      throw new StorageError("unsupported_capability", `missing_background_capability:${field}`);
    }
  }
  if (
    data.guaranteedDelivery !== "best_effort_process_local" &&
    data.guaranteedDelivery !== "at_least_once" &&
    data.guaranteedDelivery !== "exactly_once"
  ) {
    throw new StorageError("unsupported_capability", "invalid_guaranteed_delivery_capability");
  }
  if (
    !Array.isArray(data.limitations) ||
    !data.limitations.every((x) => typeof x === "string" && x.trim().length > 0)
  ) {
    throw new StorageError("unsupported_capability", "invalid_background_limitations");
  }

  if (data.durability === "ephemeral" || data.processLocal === true) {
    if (
      data.durability !== "ephemeral" ||
      data.processLocal !== true ||
      data.sharedAcrossInstances !== false ||
      data.durableTaskScheduling !== false ||
      data.crossProcessCoordination !== false ||
      data.distributedLocking !== false ||
      data.processLocalGuaranteesOnly !== true ||
      data.guaranteedDelivery !== "best_effort_process_local"
    ) {
      throw new StorageError("unsupported_capability", "inconsistent_ephemeral_background_capabilities");
    }
  }

  const snapshot: BackgroundExecutionCapabilities = Object.freeze({
    durability: data.durability,
    processLocal: data.processLocal as boolean,
    sharedAcrossInstances: data.sharedAcrossInstances as boolean,
    durableTaskScheduling: data.durableTaskScheduling as boolean,
    crossProcessCoordination: data.crossProcessCoordination as boolean,
    distributedLocking: data.distributedLocking as boolean,
    processLocalGuaranteesOnly: data.processLocalGuaranteesOnly as boolean,
    cancellationSupported: data.cancellationSupported as boolean,
    gracefulShutdownSupported: data.gracefulShutdownSupported as boolean,
    idempotentSubmissionSupported: data.idempotentSubmissionSupported as boolean,
    guaranteedDelivery: data.guaranteedDelivery,
    limitations: Object.freeze([...(data.limitations as string[])]),
  });

  return snapshot;
}

export interface RequiredStorageCapabilities {
  readonly durability?: "durable";
  readonly sharedAcrossInstances?: true;
  readonly atomicCompareAndSwap?: true;
  readonly multiRecordTransactions?: true;
  readonly idempotency?: true;
  readonly crossProcessCoordination?: true;
  readonly distributedLocking?: true;
  readonly durableTaskScheduling?: true;
  readonly taskCancellation?: true;
  readonly gracefulShutdown?: true;
}

/**
 * Fails closed when a caller or environment requires capabilities an adapter does not truthfully provide.
 */
export function assertRequiredStorageCapabilities(
  actual: PlatformStorageCapabilities | StorageCapabilities,
  required: RequiredStorageCapabilities
): void {
  const verified = validateAndSnapshotStorageCapabilities(actual);
  if (required.durability === "durable" && verified.durability !== "durable") {
    throw new StorageError("unsupported_capability", "durable_storage_required");
  }
  if (required.sharedAcrossInstances && verified.sharedAcrossInstances !== true) {
    throw new StorageError("unsupported_capability", "shared_multi_instance_storage_required");
  }
  if (required.atomicCompareAndSwap && verified.atomicCompareAndSwap !== true) {
    throw new StorageError("unsupported_capability", "atomic_compare_and_swap_required");
  }
  if (required.multiRecordTransactions && verified.transactions !== "multi_record") {
    throw new StorageError("unsupported_capability", "multi_record_transactions_required");
  }
  if (required.idempotency && verified.idempotency !== true) {
    throw new StorageError("unsupported_capability", "idempotency_support_required");
  }
  if (required.crossProcessCoordination && verified.crossProcessCoordination !== true) {
    throw new StorageError("unsupported_capability", "cross_process_coordination_required");
  }
  if (required.distributedLocking && verified.distributedLocking !== true) {
    throw new StorageError("unsupported_capability", "distributed_locking_required");
  }
  if (required.durableTaskScheduling && verified.durableTaskScheduling !== true) {
    throw new StorageError("unsupported_capability", "durable_task_scheduling_required");
  }
  if (required.taskCancellation && verified.taskCancellation !== true) {
    throw new StorageError("unsupported_capability", "task_cancellation_required");
  }
  if (required.gracefulShutdown && verified.gracefulShutdown !== true) {
    throw new StorageError("unsupported_capability", "graceful_shutdown_required");
  }
}

interface BoundCapabilityVerification<T> {
  readonly capabilityRef: object;
  readonly digest: string;
  readonly snapshot: T;
}

const adapterCapabilityBindings = new WeakMap<
  object,
  BoundCapabilityVerification<PlatformStorageCapabilities>
>();
const storageCapRefToAdapter = new WeakMap<object, object>();

const executorCapabilityBindings = new WeakMap<
  object,
  BoundCapabilityVerification<BackgroundExecutionCapabilities>
>();
const backgroundCapRefToExecutor = new WeakMap<object, object>();

function readRawCapabilitiesProperty(host: object, label: string): object {
  const desc = Reflect.getOwnPropertyDescriptor(host, "capabilities");
  let capVal: unknown;
  if (desc && desc.get) {
    capVal = desc.get.call(host);
  } else {
    capVal = (host as { readonly capabilities?: unknown }).capabilities;
  }
  if (typeof capVal !== "object" || capVal === null || Array.isArray(capVal)) {
    throw new StorageError("unsupported_capability", `${label}_capabilities_missing_or_invalid`);
  }
  return capVal;
}

/**
 * Production gate (STO-004): validates full storage capability schema, binds snapshot
 * identity to both adapter and descriptor references via WeakMap + full canonical digest,
 * detects post-validation mutation/replacement/cross-adapter substitution, and fails closed
 * in production mode unless a genuine durable & shared adapter is supplied.
 */
export function assertStorageAdapterForRuntimeMode(
  adapter: Pick<StorageAdapter, "capabilities"> | undefined,
  options: { readonly nodeEnv: string; readonly allowEphemeralInProduction?: boolean }
): PlatformStorageCapabilities {
  if (!adapter || typeof adapter !== "object" || Array.isArray(adapter)) {
    throw new StorageError("adapter_not_initialized", "storage_adapter_required");
  }
  if (!options || typeof options.nodeEnv !== "string" || !options.nodeEnv.trim()) {
    throw new StorageError("validation_failed", "runtime_node_env_required");
  }
  const normalizedEnv = options.nodeEnv.trim().toLowerCase();
  const rawCapRef = readRawCapabilitiesProperty(adapter, "storage");
  const verified = validateAndSnapshotStorageCapabilities(rawCapRef);
  const digest = computeCanonicalStorageDigest(verified);

  const boundOwner = storageCapRefToAdapter.get(rawCapRef);
  if (boundOwner !== undefined && boundOwner !== adapter) {
    throw new StorageError("unsupported_capability", "capability_descriptor_bound_to_different_adapter");
  }

  const prior = adapterCapabilityBindings.get(adapter);
  if (prior) {
    if (prior.capabilityRef !== rawCapRef) {
      throw new StorageError("unsupported_capability", "adapter_capability_descriptor_replaced");
    }
    if (prior.digest !== digest) {
      throw new StorageError("unsupported_capability", "adapter_capabilities_mutated_after_validation");
    }
  } else {
    adapterCapabilityBindings.set(adapter, {
      capabilityRef: rawCapRef,
      digest,
      snapshot: verified,
    });
    storageCapRefToAdapter.set(rawCapRef, adapter);
  }

  if (normalizedEnv === "production" && options.allowEphemeralInProduction !== true) {
    if (verified.durability !== "durable") {
      throw new StorageError("unsupported_capability", "ephemeral_storage_forbidden_in_production");
    }
    if (!verified.sharedAcrossInstances) {
      throw new StorageError("unsupported_capability", "shared_storage_required_in_production");
    }
  }

  return Object.freeze({
    ...verified,
    limitations: Object.freeze([...verified.limitations]),
  });
}

/**
 * Production gate for background executors: provides complete schema validation, full digest
 * tamper detection, descriptor replacement detection, instance binding, and production fail-closed checks.
 */
export function assertBackgroundExecutorForRuntimeMode(
  executor: { readonly capabilities: BackgroundExecutionCapabilities } | undefined,
  options: { readonly nodeEnv: string; readonly allowEphemeralInProduction?: boolean }
): BackgroundExecutionCapabilities {
  if (!executor || typeof executor !== "object" || Array.isArray(executor)) {
    throw new StorageError("adapter_not_initialized", "background_executor_required");
  }
  if (!options || typeof options.nodeEnv !== "string" || !options.nodeEnv.trim()) {
    throw new StorageError("validation_failed", "runtime_node_env_required");
  }
  const normalizedEnv = options.nodeEnv.trim().toLowerCase();
  const rawCapRef = readRawCapabilitiesProperty(executor, "background");
  const verified = validateAndSnapshotBackgroundCapabilities(rawCapRef);
  const digest = computeCanonicalStorageDigest(verified);

  const boundOwner = backgroundCapRefToExecutor.get(rawCapRef);
  if (boundOwner !== undefined && boundOwner !== executor) {
    throw new StorageError(
      "unsupported_capability",
      "background_capability_descriptor_bound_to_different_executor"
    );
  }

  const prior = executorCapabilityBindings.get(executor);
  if (prior) {
    if (prior.capabilityRef !== rawCapRef) {
      throw new StorageError("unsupported_capability", "executor_capability_descriptor_replaced");
    }
    if (prior.digest !== digest) {
      throw new StorageError("unsupported_capability", "executor_capabilities_mutated_after_validation");
    }
  } else {
    executorCapabilityBindings.set(executor, {
      capabilityRef: rawCapRef,
      digest,
      snapshot: verified,
    });
    backgroundCapRefToExecutor.set(rawCapRef, executor);
  }

  if (normalizedEnv === "production" && options.allowEphemeralInProduction !== true) {
    if (verified.durability !== "durable") {
      throw new StorageError(
        "unsupported_capability",
        "ephemeral_background_execution_forbidden_in_production"
      );
    }
    if (!verified.sharedAcrossInstances || !verified.durableTaskScheduling) {
      throw new StorageError(
        "unsupported_capability",
        "durable_shared_background_execution_required_in_production"
      );
    }
  }

  return Object.freeze({
    ...verified,
    limitations: Object.freeze([...verified.limitations]),
  });
}
