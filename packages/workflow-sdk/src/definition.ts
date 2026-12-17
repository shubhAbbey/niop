import crypto from "node:crypto";
import {
  FORBIDDEN_REQUEST_SECURITY_FIELDS,
  findForbiddenSecurityFields,
  type CapabilityRequirement,
  type WorkflowDefinition,
  type WorkflowLifecycleStatus,
  type WorkflowStepType,
} from "@niop/core-contracts";
import { compareWorkflowSemver, isValidWorkflowSemver } from "./semver.js";

export const VALID_WORKFLOW_STEP_TYPES = new Set<WorkflowStepType>([
  "condition",
  "transform",
  "agent",
  "tool",
  "approval",
  "wait",
  "notification",
  "human_task",
  "end",
]);

export const VALID_WORKFLOW_LIFECYCLE_STATUSES = new Set<WorkflowLifecycleStatus>([
  "design",
  "draft",
  "approved",
  "deprecated",
]);

export const MAX_WORKFLOW_RETRY_ATTEMPTS = 10;
export const MAX_WORKFLOW_BACKOFF_MS = 3_600_000;
export const MAX_WORKFLOW_TIMEOUT_MS = 86_400_000;
export const MAX_WORKFLOW_STEPS = 256;
export const MAX_WORKFLOW_TRANSITIONS = 1024;
const MAX_CANONICAL_DEPTH = 32;

const CANONICAL_ID_REGEX = /^[A-Za-z0-9][A-Za-z0-9._:-]*$/;

export function isValidCanonicalId(value: unknown, maxLength = 256): value is string {
  return (
    typeof value === "string" &&
    value.length > 0 &&
    value.length <= maxLength &&
    CANONICAL_ID_REGEX.test(value)
  );
}

export type PropertyInspectResult =
  | { readonly ok: true; readonly values: Readonly<Record<string, unknown>> }
  | { readonly ok: false; readonly reason: string };

/**
 * Safely snapshots plain own data properties without triggering getters,
 * coercion hooks, symbol keys, or Proxy traps.
 */
export function inspectPlainRecord(candidate: unknown): PropertyInspectResult {
  try {
    if (typeof candidate !== "object" || candidate === null || Array.isArray(candidate)) {
      return { ok: false, reason: "invalid_object_payload" };
    }
    const proto = Object.getPrototypeOf(candidate);
    if (proto !== Object.prototype && proto !== null) {
      return { ok: false, reason: "unsupported_object_prototype" };
    }
    const out: Record<string, unknown> = Object.create(null) as Record<string, unknown>;
    for (const key of Reflect.ownKeys(candidate)) {
      if (typeof key === "symbol") {
        return { ok: false, reason: "symbol_property_forbidden" };
      }
      const desc = Object.getOwnPropertyDescriptor(candidate, key);
      if (!desc) continue;
      if ("get" in desc || "set" in desc || !("value" in desc)) {
        return { ok: false, reason: "accessor_property_forbidden" };
      }
      Object.defineProperty(out, key, {
        value: desc.value,
        enumerable: true,
        writable: true,
        configurable: true,
      });
    }
    return { ok: true, values: out };
  } catch {
    return { ok: false, reason: "uninspectable_payload" };
  }
}

export function clonePlainSafe(value: unknown, depth = 0, seen = new Set<object>()): unknown {
  if (depth > MAX_CANONICAL_DEPTH) {
    throw new WorkflowValidationError("validation_failed", "payload_max_depth_exceeded");
  }
  if (
    value === null ||
    value === undefined ||
    typeof value === "string" ||
    typeof value === "boolean"
  ) {
    return value;
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      throw new WorkflowValidationError("validation_failed", "non_finite_number_forbidden");
    }
    return value;
  }
  if (typeof value !== "object") {
    throw new WorkflowValidationError("validation_failed", "unsupported_value_type");
  }
  if (seen.has(value)) {
    throw new WorkflowValidationError("validation_failed", "cyclic_payload_forbidden");
  }
  seen.add(value);
  try {
    if (Array.isArray(value)) {
      const items: unknown[] = [];
      for (let i = 0; i < value.length; i++) {
        const desc = Object.getOwnPropertyDescriptor(value, String(i));
        if (!desc || "get" in desc || "set" in desc || !("value" in desc)) {
          throw new WorkflowValidationError("validation_failed", "invalid_array_element");
        }
        items.push(clonePlainSafe(desc.value, depth + 1, seen));
      }
      return items;
    }
    const inspected = inspectPlainRecord(value);
    if (!inspected.ok) {
      throw new WorkflowValidationError("validation_failed", inspected.reason);
    }
    const copy: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(inspected.values)) {
      if (v !== undefined) {
        copy[k] = clonePlainSafe(v, depth + 1, seen);
      }
    }
    return copy;
  } finally {
    seen.delete(value);
  }
}

export function deepFreezeValue<T>(value: T): T {
  if (value === null || typeof value !== "object") {
    return value;
  }
  if (Array.isArray(value)) {
    for (const item of value) {
      deepFreezeValue(item);
    }
  } else {
    for (const key of Object.keys(value as Record<string, unknown>)) {
      deepFreezeValue((value as Record<string, unknown>)[key]);
    }
  }
  return Object.freeze(value);
}

export function canonicalJsonStringify(value: unknown, depth = 0): string {
  if (depth > MAX_CANONICAL_DEPTH) {
    throw new WorkflowValidationError("validation_failed", "canonical_depth_exceeded");
  }
  if (value === null || typeof value === "boolean" || typeof value === "string") {
    return JSON.stringify(value);
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      throw new WorkflowValidationError("validation_failed", "non_finite_number_forbidden");
    }
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalJsonStringify(item, depth + 1)).join(",")}]`;
  }
  if (typeof value === "object") {
    const inspected = inspectPlainRecord(value);
    if (!inspected.ok) {
      throw new WorkflowValidationError("validation_failed", inspected.reason);
    }
    const keys = Object.keys(inspected.values).sort();
    const parts: string[] = [];
    for (const k of keys) {
      const v = inspected.values[k];
      if (v !== undefined) {
        parts.push(`${JSON.stringify(k)}:${canonicalJsonStringify(v, depth + 1)}`);
      }
    }
    return `{${parts.join(",")}}`;
  }
  throw new WorkflowValidationError("validation_failed", "unsupported_canonical_value");
}

export function computeSha256Hex(canonical: string): string {
  return crypto.createHash("sha256").update(canonical, "utf8").digest("hex");
}

export type WorkflowSchemaPrimitiveType = "string" | "number" | "integer" | "boolean" | "array" | "object";

export interface WorkflowFieldSchema {
  readonly type: WorkflowSchemaPrimitiveType;
  readonly minLength?: number;
  readonly maxLength?: number;
  readonly minimum?: number;
  readonly maximum?: number;
  readonly itemsType?: WorkflowSchemaPrimitiveType;
}

export interface WorkflowJsonSchema {
  readonly type: "object";
  readonly required?: readonly string[];
  readonly properties?: Readonly<Record<string, WorkflowFieldSchema>>;
  readonly additionalProperties?: boolean;
}

export type StepIdempotencyStrategy =
  | "read_only"
  | "idempotency_key"
  | "reconciliation"
  | "non_idempotent";

export interface WorkflowCompensationHook {
  readonly compensationStepRef: string;
  readonly reversible: boolean;
  readonly description?: string;
}

export interface WorkflowStepSpec {
  readonly id: string;
  readonly type: WorkflowStepType;
  readonly name?: string;
  readonly targetRef?: string;
  readonly idempotent?: boolean;
  readonly idempotencyStrategy?: StepIdempotencyStrategy;
  readonly requiresApproval?: boolean;
  readonly timeoutMs?: number;
  readonly compensationHook?: WorkflowCompensationHook;
  readonly requiredCapabilities?: readonly string[];
  readonly requiredPermissions?: readonly string[];
}

export interface WorkflowTransitionSpec {
  readonly from: string;
  readonly to: string;
  readonly condition?: string;
}

export interface WorkflowRetryPolicy {
  readonly maxAttempts: number;
  readonly initialBackoffMs: number;
  readonly maxBackoffMs: number;
  readonly backoffMultiplier: number;
  readonly jitterRatio: number;
  readonly retryableErrorCodes?: readonly string[];
}

export interface WorkflowTimeoutPolicy {
  readonly maxDurationMs: number;
  readonly maxStepDurationMs?: number;
  readonly maxWaitDurationMs?: number;
}

export interface WorkflowCancellationPolicy {
  readonly allowCancelWhenRunning: boolean;
  readonly allowCancelWhenWaiting: boolean;
  readonly compensationRequired?: boolean;
}

export interface WorkflowApprovalMetadata {
  readonly required: boolean;
  readonly highImpactActionsRequireApproval: boolean;
  readonly bindActionDigest: boolean;
}

export interface WorkflowDefinitionSpec<TInput = unknown> extends WorkflowDefinition<TInput> {
  readonly owner: string;
  readonly initialStepId?: string;
  readonly inputSchema: WorkflowJsonSchema;
  readonly outputSchema: WorkflowJsonSchema;
  steps: WorkflowStepSpec[];
  transitions: WorkflowTransitionSpec[];
  readonly requiredCapabilities: CapabilityRequirement[];
  readonly requiredPermissions: string[];
  readonly retryPolicy: WorkflowRetryPolicy;
  readonly timeoutPolicy: WorkflowTimeoutPolicy;
  readonly cancellationPolicy: WorkflowCancellationPolicy;
  readonly approvalPolicy?: WorkflowApprovalMetadata;
  readonly allowCycles?: boolean;
  readonly status: WorkflowLifecycleStatus;
  readonly publishedAt?: string;
  readonly publishedBy?: string;
}

export interface ValidatedWorkflowDefinition<TInput = unknown>
  extends WorkflowDefinitionSpec<TInput> {
  readonly initialStepId: string;
  readonly definitionDigest: string;
  readonly approvalPolicy: Readonly<WorkflowApprovalMetadata>;
}

export class WorkflowValidationError extends Error {
  readonly code: string;
  readonly reason: string;

  constructor(code: string, reason: string) {
    super(`${code}:${reason}`);
    this.name = "WorkflowValidationError";
    this.code = code;
    this.reason = reason;
  }
}

const VALID_FIELD_TYPES = new Set<WorkflowSchemaPrimitiveType>([
  "string",
  "number",
  "integer",
  "boolean",
  "array",
  "object",
]);

const VALID_IDEMPOTENCY_STRATEGIES = new Set<StepIdempotencyStrategy>([
  "read_only",
  "idempotency_key",
  "reconciliation",
  "non_idempotent",
]);

function validateAndCloneFieldSchema(raw: unknown): WorkflowFieldSchema {
  const inspected = inspectPlainRecord(raw);
  if (!inspected.ok) {
    throw new WorkflowValidationError("validation_failed", "invalid_field_schema");
  }
  const f = inspected.values;
  if (!VALID_FIELD_TYPES.has(f.type as WorkflowSchemaPrimitiveType)) {
    throw new WorkflowValidationError("validation_failed", "invalid_schema_field_type");
  }
  const out: {
    type: WorkflowSchemaPrimitiveType;
    minLength?: number;
    maxLength?: number;
    minimum?: number;
    maximum?: number;
    itemsType?: WorkflowSchemaPrimitiveType;
  } = { type: f.type as WorkflowSchemaPrimitiveType };

  if (f.minLength !== undefined) {
    if (typeof f.minLength !== "number" || !Number.isSafeInteger(f.minLength) || f.minLength < 0) {
      throw new WorkflowValidationError("validation_failed", "invalid_schema_bounds");
    }
    out.minLength = f.minLength;
  }
  if (f.maxLength !== undefined) {
    if (
      typeof f.maxLength !== "number" ||
      !Number.isSafeInteger(f.maxLength) ||
      f.maxLength < (out.minLength ?? 0)
    ) {
      throw new WorkflowValidationError("validation_failed", "invalid_schema_bounds");
    }
    out.maxLength = f.maxLength;
  }
  if (f.minimum !== undefined) {
    if (typeof f.minimum !== "number" || !Number.isFinite(f.minimum)) {
      throw new WorkflowValidationError("validation_failed", "invalid_schema_bounds");
    }
    out.minimum = f.minimum;
  }
  if (f.maximum !== undefined) {
    if (
      typeof f.maximum !== "number" ||
      !Number.isFinite(f.maximum) ||
      (out.minimum !== undefined && f.maximum < out.minimum)
    ) {
      throw new WorkflowValidationError("validation_failed", "invalid_schema_bounds");
    }
    out.maximum = f.maximum;
  }
  if (f.itemsType !== undefined) {
    if (!VALID_FIELD_TYPES.has(f.itemsType as WorkflowSchemaPrimitiveType)) {
      throw new WorkflowValidationError("validation_failed", "invalid_schema_items_type");
    }
    out.itemsType = f.itemsType as WorkflowSchemaPrimitiveType;
  }
  return Object.freeze(out);
}

export function validateAndCloneWorkflowSchema(raw: unknown): WorkflowJsonSchema {
  const inspected = inspectPlainRecord(raw);
  if (!inspected.ok) {
    throw new WorkflowValidationError("validation_failed", "invalid_workflow_schema");
  }
  const s = inspected.values;
  if (s.type !== "object") {
    throw new WorkflowValidationError("validation_failed", "workflow_schema_must_be_object");
  }
  if (s.additionalProperties !== undefined && typeof s.additionalProperties !== "boolean") {
    throw new WorkflowValidationError("validation_failed", "invalid_additional_properties_flag");
  }

  const properties: Record<string, WorkflowFieldSchema> = {};
  if (s.properties !== undefined) {
    const propsInspect = inspectPlainRecord(s.properties);
    if (!propsInspect.ok) {
      throw new WorkflowValidationError("validation_failed", "invalid_schema_properties");
    }
    for (const [key, fieldRaw] of Object.entries(propsInspect.values)) {
      if (!isValidCanonicalId(key, 128)) {
        throw new WorkflowValidationError("validation_failed", "invalid_schema_property_name");
      }
      properties[key] = validateAndCloneFieldSchema(fieldRaw);
    }
  }

  const required: string[] = [];
  if (s.required !== undefined) {
    if (!Array.isArray(s.required)) {
      throw new WorkflowValidationError("validation_failed", "invalid_schema_required_list");
    }
    const seen = new Set<string>();
    for (const item of s.required) {
      if (!isValidCanonicalId(item, 128) || seen.has(item)) {
        throw new WorkflowValidationError("validation_failed", "invalid_schema_required_entry");
      }
      if (s.properties !== undefined && !(item in properties)) {
        throw new WorkflowValidationError("validation_failed", "required_property_undeclared");
      }
      seen.add(item);
      required.push(item);
    }
  }

  return deepFreezeValue({
    type: "object",
    required: [...required],
    properties,
    additionalProperties: s.additionalProperties ?? false,
  });
}

function matchesFieldType(value: unknown, expectedType: WorkflowSchemaPrimitiveType): boolean {
  if (expectedType === "string") return typeof value === "string";
  if (expectedType === "boolean") return typeof value === "boolean";
  if (expectedType === "number") return typeof value === "number" && Number.isFinite(value);
  if (expectedType === "integer") return typeof value === "number" && Number.isSafeInteger(value);
  if (expectedType === "array") return Array.isArray(value);
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/**
 * Validates an execution input or output payload against its declared schema
 * and blocks forbidden caller security claim fields.
 */
export function validatePayloadAgainstWorkflowSchema(
  payload: unknown,
  schema: WorkflowJsonSchema,
  options?: { readonly checkForbiddenSecurityFields?: boolean }
): Readonly<Record<string, unknown>> {
  const cloned = clonePlainSafe(payload);
  const inspected = inspectPlainRecord(cloned);
  if (!inspected.ok) {
    throw new WorkflowValidationError("validation_failed", "payload_must_be_plain_object");
  }
  const record = inspected.values;

  if (options?.checkForbiddenSecurityFields !== false) {
    const forbidden = findForbiddenSecurityFields(record);
    if (forbidden.length > 0) {
      throw new WorkflowValidationError(
        "validation_failed",
        `forbidden_security_fields:${forbidden.join(",")}`
      );
    }
    for (const key of FORBIDDEN_REQUEST_SECURITY_FIELDS) {
      if (Object.prototype.hasOwnProperty.call(record, key)) {
        throw new WorkflowValidationError("validation_failed", `forbidden_security_fields:${key}`);
      }
    }
  }

  for (const reqKey of schema.required ?? []) {
    if (!Object.prototype.hasOwnProperty.call(record, reqKey) || record[reqKey] === undefined) {
      throw new WorkflowValidationError("validation_failed", `missing_required_field:${reqKey}`);
    }
  }

  const properties = schema.properties ?? {};
  for (const [key, val] of Object.entries(record)) {
    const fieldSchema = properties[key];
    if (!fieldSchema) {
      if (schema.additionalProperties === false) {
        throw new WorkflowValidationError("validation_failed", `unexpected_property:${key}`);
      }
      continue;
    }
    if (!matchesFieldType(val, fieldSchema.type)) {
      throw new WorkflowValidationError("validation_failed", `invalid_type:${key}`);
    }
    if (typeof val === "string") {
      if (fieldSchema.minLength !== undefined && val.length < fieldSchema.minLength) {
        throw new WorkflowValidationError("validation_failed", `string_too_short:${key}`);
      }
      if (fieldSchema.maxLength !== undefined && val.length > fieldSchema.maxLength) {
        throw new WorkflowValidationError("validation_failed", `string_too_long:${key}`);
      }
    }
    if (typeof val === "number") {
      if (fieldSchema.minimum !== undefined && val < fieldSchema.minimum) {
        throw new WorkflowValidationError("validation_failed", `number_below_minimum:${key}`);
      }
      if (fieldSchema.maximum !== undefined && val > fieldSchema.maximum) {
        throw new WorkflowValidationError("validation_failed", `number_above_maximum:${key}`);
      }
    }
    if (Array.isArray(val) && fieldSchema.itemsType !== undefined) {
      for (const item of val) {
        if (!matchesFieldType(item, fieldSchema.itemsType)) {
          throw new WorkflowValidationError("validation_failed", `invalid_array_item:${key}`);
        }
      }
    }
  }

  return deepFreezeValue({ ...record });
}

function validateRetryPolicy(raw: unknown): WorkflowRetryPolicy {
  const inspected = inspectPlainRecord(raw);
  if (!inspected.ok) {
    throw new WorkflowValidationError("validation_failed", "invalid_retry_policy");
  }
  const p = inspected.values;
  if (
    typeof p.maxAttempts !== "number" ||
    !Number.isSafeInteger(p.maxAttempts) ||
    p.maxAttempts < 1 ||
    p.maxAttempts > MAX_WORKFLOW_RETRY_ATTEMPTS
  ) {
    throw new WorkflowValidationError("validation_failed", "invalid_retry_max_attempts");
  }
  if (
    typeof p.initialBackoffMs !== "number" ||
    !Number.isSafeInteger(p.initialBackoffMs) ||
    p.initialBackoffMs < 0 ||
    p.initialBackoffMs > MAX_WORKFLOW_BACKOFF_MS
  ) {
    throw new WorkflowValidationError("validation_failed", "invalid_retry_initial_backoff");
  }
  if (
    typeof p.maxBackoffMs !== "number" ||
    !Number.isSafeInteger(p.maxBackoffMs) ||
    p.maxBackoffMs < p.initialBackoffMs ||
    p.maxBackoffMs > MAX_WORKFLOW_BACKOFF_MS
  ) {
    throw new WorkflowValidationError("validation_failed", "invalid_retry_max_backoff");
  }
  if (
    typeof p.backoffMultiplier !== "number" ||
    !Number.isFinite(p.backoffMultiplier) ||
    p.backoffMultiplier < 1 ||
    p.backoffMultiplier > 10
  ) {
    throw new WorkflowValidationError("validation_failed", "invalid_retry_multiplier");
  }
  if (
    typeof p.jitterRatio !== "number" ||
    !Number.isFinite(p.jitterRatio) ||
    p.jitterRatio < 0 ||
    p.jitterRatio > 1
  ) {
    throw new WorkflowValidationError("validation_failed", "invalid_retry_jitter_ratio");
  }
  let retryableErrorCodes: string[] | undefined;
  if (p.retryableErrorCodes !== undefined) {
    if (!Array.isArray(p.retryableErrorCodes)) {
      throw new WorkflowValidationError("validation_failed", "invalid_retryable_error_codes");
    }
    retryableErrorCodes = [];
    for (const code of p.retryableErrorCodes) {
      if (!isValidCanonicalId(code, 128)) {
        throw new WorkflowValidationError("validation_failed", "invalid_retryable_error_code");
      }
      retryableErrorCodes.push(code);
    }
  }
  return deepFreezeValue({
    maxAttempts: p.maxAttempts,
    initialBackoffMs: p.initialBackoffMs,
    maxBackoffMs: p.maxBackoffMs,
    backoffMultiplier: p.backoffMultiplier,
    jitterRatio: p.jitterRatio,
    ...(retryableErrorCodes !== undefined ? { retryableErrorCodes } : {}),
  });
}

function validateTimeoutPolicy(raw: unknown): WorkflowTimeoutPolicy {
  const inspected = inspectPlainRecord(raw);
  if (!inspected.ok) {
    throw new WorkflowValidationError("validation_failed", "invalid_timeout_policy");
  }
  const p = inspected.values;
  if (
    typeof p.maxDurationMs !== "number" ||
    !Number.isSafeInteger(p.maxDurationMs) ||
    p.maxDurationMs <= 0 ||
    p.maxDurationMs > MAX_WORKFLOW_TIMEOUT_MS
  ) {
    throw new WorkflowValidationError("validation_failed", "invalid_max_duration_ms");
  }
  let maxStepDurationMs: number | undefined;
  if (p.maxStepDurationMs !== undefined) {
    if (
      typeof p.maxStepDurationMs !== "number" ||
      !Number.isSafeInteger(p.maxStepDurationMs) ||
      p.maxStepDurationMs <= 0 ||
      p.maxStepDurationMs > p.maxDurationMs
    ) {
      throw new WorkflowValidationError("validation_failed", "invalid_max_step_duration_ms");
    }
    maxStepDurationMs = p.maxStepDurationMs;
  }
  let maxWaitDurationMs: number | undefined;
  if (p.maxWaitDurationMs !== undefined) {
    if (
      typeof p.maxWaitDurationMs !== "number" ||
      !Number.isSafeInteger(p.maxWaitDurationMs) ||
      p.maxWaitDurationMs <= 0 ||
      p.maxWaitDurationMs > p.maxDurationMs
    ) {
      throw new WorkflowValidationError("validation_failed", "invalid_max_wait_duration_ms");
    }
    maxWaitDurationMs = p.maxWaitDurationMs;
  }
  return Object.freeze({
    maxDurationMs: p.maxDurationMs,
    ...(maxStepDurationMs !== undefined ? { maxStepDurationMs } : {}),
    ...(maxWaitDurationMs !== undefined ? { maxWaitDurationMs } : {}),
  });
}

function validateCancellationPolicy(raw: unknown): WorkflowCancellationPolicy {
  const inspected = inspectPlainRecord(raw);
  if (!inspected.ok) {
    throw new WorkflowValidationError("validation_failed", "invalid_cancellation_policy");
  }
  const p = inspected.values;
  if (typeof p.allowCancelWhenRunning !== "boolean" || typeof p.allowCancelWhenWaiting !== "boolean") {
    throw new WorkflowValidationError("validation_failed", "invalid_cancellation_policy_flags");
  }
  if (p.compensationRequired !== undefined && typeof p.compensationRequired !== "boolean") {
    throw new WorkflowValidationError("validation_failed", "invalid_cancellation_compensation_flag");
  }
  return Object.freeze({
    allowCancelWhenRunning: p.allowCancelWhenRunning,
    allowCancelWhenWaiting: p.allowCancelWhenWaiting,
    ...(p.compensationRequired !== undefined ? { compensationRequired: p.compensationRequired } : {}),
  });
}

/**
 * Validates and deeply freezes a product-agnostic versioned workflow definition,
 * checking structural schemas, step types, reachability, cycle restrictions, retry/timeout bounds,
 * and deterministic canonical digest integrity. Never silently repairs invalid definitions.
 */
export function validateWorkflowDefinition<TInput = unknown>(
  rawDefinition: WorkflowDefinitionSpec<TInput>
): ValidatedWorkflowDefinition<TInput> {
  const inspected = inspectPlainRecord(rawDefinition);
  if (!inspected.ok) {
    throw new WorkflowValidationError("validation_failed", inspected.reason);
  }
  const def = inspected.values;

  if (!isValidCanonicalId(def.id, 128)) {
    throw new WorkflowValidationError("validation_failed", "invalid_workflow_id");
  }
  if (!isValidWorkflowSemver(def.version)) {
    throw new WorkflowValidationError("validation_failed", "invalid_workflow_version");
  }
  if (!isValidCanonicalId(def.owner, 128)) {
    throw new WorkflowValidationError("validation_failed", "invalid_workflow_owner");
  }
  if (!VALID_WORKFLOW_LIFECYCLE_STATUSES.has(def.status as WorkflowLifecycleStatus)) {
    throw new WorkflowValidationError("validation_failed", "invalid_workflow_status");
  }
  if (def.allowCycles !== undefined && typeof def.allowCycles !== "boolean") {
    throw new WorkflowValidationError("validation_failed", "invalid_allow_cycles_flag");
  }
  const allowCycles = def.allowCycles === true;

  const inputSchema = validateAndCloneWorkflowSchema(def.inputSchema);
  const outputSchema = validateAndCloneWorkflowSchema(def.outputSchema);
  const retryPolicy = validateRetryPolicy(def.retryPolicy);
  const timeoutPolicy = validateTimeoutPolicy(def.timeoutPolicy);
  const cancellationPolicy = validateCancellationPolicy(def.cancellationPolicy);

  let highImpactRequireApproval = true;
  if (def.highImpactActionsRequireApproval !== undefined) {
    if (typeof def.highImpactActionsRequireApproval !== "boolean") {
      throw new WorkflowValidationError("validation_failed", "invalid_high_impact_approval_flag");
    }
    highImpactRequireApproval = def.highImpactActionsRequireApproval;
  }

  let approvalPolicy: WorkflowApprovalMetadata = {
    required: false,
    highImpactActionsRequireApproval: highImpactRequireApproval,
    bindActionDigest: true,
  };
  if (def.approvalPolicy !== undefined) {
    const apInspect = inspectPlainRecord(def.approvalPolicy);
    if (!apInspect.ok) {
      throw new WorkflowValidationError("validation_failed", "invalid_approval_policy");
    }
    const ap = apInspect.values;
    if (
      typeof ap.required !== "boolean" ||
      typeof ap.highImpactActionsRequireApproval !== "boolean" ||
      typeof ap.bindActionDigest !== "boolean"
    ) {
      throw new WorkflowValidationError("validation_failed", "invalid_approval_policy_fields");
    }
    approvalPolicy = Object.freeze({
      required: ap.required,
      highImpactActionsRequireApproval: ap.highImpactActionsRequireApproval,
      bindActionDigest: ap.bindActionDigest,
    });
  }

  if (!Array.isArray(def.requiredCapabilities)) {
    throw new WorkflowValidationError("validation_failed", "invalid_required_capabilities");
  }
  const requiredCapabilities: CapabilityRequirement[] = [];
  for (const capRaw of def.requiredCapabilities) {
    const capInspect = inspectPlainRecord(capRaw);
    if (
      !capInspect.ok ||
      !isValidCanonicalId(capInspect.values.moduleId, 128) ||
      !isValidCanonicalId(capInspect.values.capability, 128)
    ) {
      throw new WorkflowValidationError("validation_failed", "invalid_required_capability");
    }
    requiredCapabilities.push({
      moduleId: capInspect.values.moduleId,
      capability: capInspect.values.capability,
    });
  }

  if (!Array.isArray(def.requiredPermissions)) {
    throw new WorkflowValidationError("validation_failed", "invalid_required_permissions");
  }
  const requiredPermissions: string[] = [];
  for (const perm of def.requiredPermissions) {
    if (!isValidCanonicalId(perm, 128)) {
      throw new WorkflowValidationError("validation_failed", "invalid_required_permission");
    }
    requiredPermissions.push(perm);
  }

  if (!Array.isArray(def.steps) || def.steps.length === 0 || def.steps.length > MAX_WORKFLOW_STEPS) {
    throw new WorkflowValidationError("validation_failed", "invalid_workflow_steps");
  }

  const normalizedSteps: WorkflowStepSpec[] = [];
  const stepMap = new Map<string, WorkflowStepSpec>();
  for (let i = 0; i < def.steps.length; i++) {
    const rawStep = def.steps[i];
    const stepInspect = inspectPlainRecord(rawStep);
    if (!stepInspect.ok) {
      throw new WorkflowValidationError("validation_failed", "invalid_workflow_step");
    }
    const s = stepInspect.values;
    if (!isValidCanonicalId(s.id, 128)) {
      throw new WorkflowValidationError("validation_failed", "invalid_step_id");
    }
    if (stepMap.has(s.id)) {
      throw new WorkflowValidationError("validation_failed", `duplicate_step_id:${s.id}`);
    }
    if (!VALID_WORKFLOW_STEP_TYPES.has(s.type as WorkflowStepType)) {
      throw new WorkflowValidationError("validation_failed", `unsupported_step_type:${String(s.type)}`);
    }
    if (s.name !== undefined && (typeof s.name !== "string" || s.name.trim().length === 0)) {
      throw new WorkflowValidationError("validation_failed", `invalid_step_name:${s.id}`);
    }
    if (s.targetRef !== undefined && !isValidCanonicalId(s.targetRef, 256)) {
      throw new WorkflowValidationError("validation_failed", `invalid_step_target_ref:${s.id}`);
    }
    if (s.idempotent !== undefined && typeof s.idempotent !== "boolean") {
      throw new WorkflowValidationError("validation_failed", `invalid_step_idempotent:${s.id}`);
    }
    if (
      s.idempotencyStrategy !== undefined &&
      !VALID_IDEMPOTENCY_STRATEGIES.has(s.idempotencyStrategy as StepIdempotencyStrategy)
    ) {
      throw new WorkflowValidationError("validation_failed", `invalid_idempotency_strategy:${s.id}`);
    }
    if (s.requiresApproval !== undefined && typeof s.requiresApproval !== "boolean") {
      throw new WorkflowValidationError("validation_failed", `invalid_step_approval_flag:${s.id}`);
    }
    if (s.timeoutMs !== undefined) {
      const isWaitOrApprovalStep = s.type === "wait" || s.type === "approval";
      const maxAllowedStepTimeout = isWaitOrApprovalStep
        ? (timeoutPolicy.maxWaitDurationMs ?? timeoutPolicy.maxDurationMs)
        : (timeoutPolicy.maxStepDurationMs ?? timeoutPolicy.maxDurationMs);
      if (
        typeof s.timeoutMs !== "number" ||
        !Number.isSafeInteger(s.timeoutMs) ||
        s.timeoutMs <= 0 ||
        s.timeoutMs > maxAllowedStepTimeout
      ) {
        throw new WorkflowValidationError("validation_failed", `invalid_step_timeout:${s.id}`);
      }
    }

    let compensationHook: WorkflowCompensationHook | undefined;
    if (s.compensationHook !== undefined) {
      const chInspect = inspectPlainRecord(s.compensationHook);
      if (!chInspect.ok) {
        throw new WorkflowValidationError("validation_failed", `invalid_compensation_hook:${s.id}`);
      }
      const ch = chInspect.values;
      if (
        !isValidCanonicalId(ch.compensationStepRef, 256) ||
        typeof ch.reversible !== "boolean"
      ) {
        throw new WorkflowValidationError("validation_failed", `invalid_compensation_hook:${s.id}`);
      }
      if (ch.description !== undefined && typeof ch.description !== "string") {
        throw new WorkflowValidationError("validation_failed", `invalid_compensation_hook:${s.id}`);
      }
      compensationHook = {
        compensationStepRef: ch.compensationStepRef,
        reversible: ch.reversible,
        ...(ch.description !== undefined ? { description: ch.description } : {}),
      };
    }

    const stepPermissions: string[] = [];
    if (s.requiredPermissions !== undefined) {
      if (!Array.isArray(s.requiredPermissions)) {
        throw new WorkflowValidationError("validation_failed", `invalid_step_permissions:${s.id}`);
      }
      for (const sp of s.requiredPermissions) {
        if (!isValidCanonicalId(sp, 128)) {
          throw new WorkflowValidationError("validation_failed", `invalid_step_permission:${s.id}`);
        }
        stepPermissions.push(sp);
      }
    }

    const stepCapabilities: string[] = [];
    if (s.requiredCapabilities !== undefined) {
      if (!Array.isArray(s.requiredCapabilities)) {
        throw new WorkflowValidationError("validation_failed", `invalid_step_capabilities:${s.id}`);
      }
      for (const sc of s.requiredCapabilities) {
        if (!isValidCanonicalId(sc, 128)) {
          throw new WorkflowValidationError("validation_failed", `invalid_step_capability:${s.id}`);
        }
        stepCapabilities.push(sc);
      }
    }

    const normalizedStep: WorkflowStepSpec = {
      id: s.id,
      type: s.type as WorkflowStepType,
      ...(typeof s.name === "string" ? { name: s.name.trim() } : {}),
      ...(typeof s.targetRef === "string" ? { targetRef: s.targetRef } : {}),
      ...(s.idempotent !== undefined ? { idempotent: s.idempotent } : {}),
      ...(s.idempotencyStrategy !== undefined
        ? { idempotencyStrategy: s.idempotencyStrategy as StepIdempotencyStrategy }
        : {}),
      ...(s.requiresApproval !== undefined ? { requiresApproval: s.requiresApproval } : {}),
      ...(typeof s.timeoutMs === "number" ? { timeoutMs: s.timeoutMs } : {}),
      ...(compensationHook !== undefined ? { compensationHook } : {}),
      ...(s.requiredPermissions !== undefined ? { requiredPermissions: stepPermissions } : {}),
      ...(s.requiredCapabilities !== undefined ? { requiredCapabilities: stepCapabilities } : {}),
    };
    normalizedSteps.push(normalizedStep);
    stepMap.set(normalizedStep.id, normalizedStep);
  }

  const initialStepId =
    def.initialStepId !== undefined ? def.initialStepId : normalizedSteps[0]!.id;
  if (!isValidCanonicalId(initialStepId, 128) || !stepMap.has(initialStepId)) {
    throw new WorkflowValidationError("validation_failed", "invalid_initial_step_id");
  }

  if (
    !Array.isArray(def.transitions) ||
    def.transitions.length > MAX_WORKFLOW_TRANSITIONS
  ) {
    throw new WorkflowValidationError("validation_failed", "invalid_workflow_transitions");
  }

  const normalizedTransitions: WorkflowTransitionSpec[] = [];
  const adjacency = new Map<string, WorkflowTransitionSpec[]>();
  for (const stepId of stepMap.keys()) {
    adjacency.set(stepId, []);
  }
  const seenTransitions = new Set<string>();

  for (const rawTrans of def.transitions) {
    const trInspect = inspectPlainRecord(rawTrans);
    if (!trInspect.ok) {
      throw new WorkflowValidationError("validation_failed", "invalid_transition_entry");
    }
    const tr = trInspect.values;
    if (!isValidCanonicalId(tr.from, 128) || !stepMap.has(tr.from)) {
      throw new WorkflowValidationError(
        "validation_failed",
        `unknown_transition_source:${String(tr.from)}`
      );
    }
    if (!isValidCanonicalId(tr.to, 128) || !stepMap.has(tr.to)) {
      throw new WorkflowValidationError(
        "validation_failed",
        `unknown_transition_target:${String(tr.to)}`
      );
    }
    const sourceStep = stepMap.get(tr.from)!;
    if (sourceStep.type === "end") {
      throw new WorkflowValidationError("validation_failed", `end_step_cannot_transition:${tr.from}`);
    }
    if (!allowCycles && tr.from === tr.to) {
      throw new WorkflowValidationError("validation_failed", `cyclic_transition_forbidden:${tr.from}`);
    }
    let condition: string | undefined;
    if (tr.condition !== undefined) {
      if (typeof tr.condition !== "string" || tr.condition.trim().length === 0 || tr.condition.length > 512) {
        throw new WorkflowValidationError("validation_failed", "invalid_transition_condition");
      }
      condition = tr.condition.trim();
    }
    const transitionKey = `${tr.from}\0${tr.to}\0${condition ?? ""}`;
    if (seenTransitions.has(transitionKey)) {
      throw new WorkflowValidationError("validation_failed", "duplicate_transition");
    }
    seenTransitions.add(transitionKey);

    const normalizedTr: WorkflowTransitionSpec = {
      from: tr.from,
      to: tr.to,
      ...(condition !== undefined ? { condition } : {}),
    };
    normalizedTransitions.push(normalizedTr);
    adjacency.get(tr.from)!.push(normalizedTr);
  }

  // Enforce non-terminal steps define at least one outbound transition and at least one "end" step exists.
  let hasEndStep = false;
  for (const step of normalizedSteps) {
    if (step.type === "end") {
      hasEndStep = true;
    } else if ((adjacency.get(step.id) ?? []).length === 0) {
      throw new WorkflowValidationError("validation_failed", `dead_end_step:${step.id}`);
    }
  }
  if (!hasEndStep) {
    throw new WorkflowValidationError("validation_failed", "missing_terminal_end_step");
  }

  // Validate reachability from initialStepId and check cycle constraint via 3-color DFS.
  const reachable = new Set<string>();
  const color = new Map<string, "visiting" | "visited">();
  let reachesEnd = false;

  const visit = (stepId: string) => {
    color.set(stepId, "visiting");
    reachable.add(stepId);
    const step = stepMap.get(stepId)!;
    if (step.type === "end") {
      reachesEnd = true;
    }
    for (const tr of adjacency.get(stepId) ?? []) {
      const targetColor = color.get(tr.to);
      if (targetColor === "visiting" && !allowCycles) {
        throw new WorkflowValidationError("validation_failed", `cyclic_path_forbidden:${tr.to}`);
      }
      if (!targetColor) {
        visit(tr.to);
      }
    }
    color.set(stepId, "visited");
  };
  visit(initialStepId);

  if (reachable.size !== normalizedSteps.length) {
    const unreachable = normalizedSteps.find((s) => !reachable.has(s.id))!.id;
    throw new WorkflowValidationError("validation_failed", `unreachable_step:${unreachable}`);
  }
  if (!reachesEnd) {
    throw new WorkflowValidationError("validation_failed", "no_reachable_end_step");
  }

  const canonicalPayload = canonicalJsonStringify({
    id: def.id,
    version: def.version,
    owner: def.owner,
    initialStepId,
    inputSchema,
    outputSchema,
    steps: normalizedSteps,
    transitions: normalizedTransitions,
    requiredCapabilities,
    requiredPermissions,
    retryPolicy,
    timeoutPolicy,
    cancellationPolicy,
    approvalPolicy,
    highImpactActionsRequireApproval: highImpactRequireApproval,
    allowCycles,
  });
  const computedDigest = computeSha256Hex(canonicalPayload);

  if (def.definitionDigest !== undefined) {
    if (typeof def.definitionDigest !== "string" || def.definitionDigest !== computedDigest) {
      throw new WorkflowValidationError("validation_failed", "definition_digest_mismatch");
    }
  }

  const clonedInput =
    def.input !== undefined ? (clonePlainSafe(def.input) as TInput) : (undefined as unknown as TInput);

  return deepFreezeValue({
    id: def.id,
    version: def.version,
    owner: def.owner,
    initialStepId,
    input: clonedInput,
    inputSchema,
    outputSchema,
    ...(typeof def.inputSchemaRef === "string" ? { inputSchemaRef: def.inputSchemaRef } : {}),
    ...(typeof def.outputSchemaRef === "string" ? { outputSchemaRef: def.outputSchemaRef } : {}),
    steps: normalizedSteps,
    transitions: normalizedTransitions,
    requiredCapabilities,
    requiredPermissions,
    retryPolicy,
    timeoutPolicy,
    cancellationPolicy,
    approvalPolicy,
    highImpactActionsRequireApproval: highImpactRequireApproval,
    allowCycles,
    status: def.status as WorkflowLifecycleStatus,
    ...(typeof def.publishedAt === "string" ? { publishedAt: def.publishedAt } : {}),
    ...(typeof def.publishedBy === "string" ? { publishedBy: def.publishedBy } : {}),
    definitionDigest: computedDigest,
  });
}

export interface WorkflowDefinitionRegistryPort {
  register(definition: WorkflowDefinition<unknown>): void;
  get(workflowId: string, version?: string): WorkflowDefinition<unknown> | undefined;
}

/**
 * Process-local immutable versioned workflow definition registry (ADR-008 Option A).
 * Published versions are strictly immutable; changes require registering a new SemVer version.
 */
export class InMemoryWorkflowDefinitionRegistry implements WorkflowDefinitionRegistryPort {
  private readonly definitionsByVersion = new Map<string, ValidatedWorkflowDefinition<unknown>>();
  private readonly versionsByWorkflowId = new Map<string, Set<string>>();

  register(definition: WorkflowDefinition<unknown> | WorkflowDefinitionSpec<unknown>): ValidatedWorkflowDefinition<unknown> {
    const validated = validateWorkflowDefinition(definition as WorkflowDefinitionSpec<unknown>);
    const compositeKey = `${validated.id}@${validated.version}`;
    const existing = this.definitionsByVersion.get(compositeKey);
    if (existing) {
      if (existing.status === "approved" || existing.status === "deprecated") {
        throw new WorkflowValidationError(
          "published_workflow_immutable",
          `cannot_mutate_published_version:${compositeKey}`
        );
      }
      throw new WorkflowValidationError(
        "duplicate_workflow_version",
        `workflow_version_already_exists:${compositeKey}`
      );
    }

    const stored = deepFreezeValue(clonePlainSafe(validated) as ValidatedWorkflowDefinition<unknown>);
    this.definitionsByVersion.set(compositeKey, stored);
    let versions = this.versionsByWorkflowId.get(validated.id);
    if (!versions) {
      versions = new Set<string>();
      this.versionsByWorkflowId.set(validated.id, versions);
    }
    versions.add(validated.version);
    return deepFreezeValue(clonePlainSafe(stored) as ValidatedWorkflowDefinition<unknown>);
  }

  /**
   * Explicitly publishes a validated draft/design version as immutable `"approved"`.
   * Once published, neither definition fields nor version metadata can be mutated.
   */
  publish(
    workflowId: string,
    version: string,
    publisherId: string,
    publishedAt = new Date().toISOString()
  ): ValidatedWorkflowDefinition<unknown> {
    if (!isValidCanonicalId(publisherId, 128)) {
      throw new WorkflowValidationError("validation_failed", "invalid_publisher_id");
    }
    const key = `${workflowId}@${version}`;
    const existing = this.definitionsByVersion.get(key);
    if (!existing) {
      throw new WorkflowValidationError("workflow_not_found", key);
    }
    if (existing.status === "approved" || existing.status === "deprecated") {
      throw new WorkflowValidationError("published_workflow_immutable", key);
    }
    const published = deepFreezeValue({
      ...(clonePlainSafe(existing) as ValidatedWorkflowDefinition<unknown>),
      status: "approved" as const,
      publishedAt,
      publishedBy: publisherId,
    });
    this.definitionsByVersion.set(key, published);
    return deepFreezeValue(clonePlainSafe(published) as ValidatedWorkflowDefinition<unknown>);
  }

  deprecate(workflowId: string, version: string): ValidatedWorkflowDefinition<unknown> {
    const key = `${workflowId}@${version}`;
    const existing = this.definitionsByVersion.get(key);
    if (!existing) {
      throw new WorkflowValidationError("workflow_not_found", key);
    }
    if (existing.status === "deprecated") {
      return deepFreezeValue(clonePlainSafe(existing) as ValidatedWorkflowDefinition<unknown>);
    }
    if (existing.status !== "approved") {
      throw new WorkflowValidationError("validation_failed", "only_approved_version_can_be_deprecated");
    }
    const deprecated = deepFreezeValue({
      ...(clonePlainSafe(existing) as ValidatedWorkflowDefinition<unknown>),
      status: "deprecated" as const,
    });
    this.definitionsByVersion.set(key, deprecated);
    return deepFreezeValue(clonePlainSafe(deprecated) as ValidatedWorkflowDefinition<unknown>);
  }

  get(workflowId: string, version?: string): ValidatedWorkflowDefinition<unknown> | undefined {
    if (!isValidCanonicalId(workflowId, 128)) {
      return undefined;
    }
    if (version !== undefined) {
      if (!isValidWorkflowSemver(version)) {
        return undefined;
      }
      const found = this.definitionsByVersion.get(`${workflowId}@${version}`);
      return found
        ? deepFreezeValue(clonePlainSafe(found) as ValidatedWorkflowDefinition<unknown>)
        : undefined;
    }
    const versions = this.versionsByWorkflowId.get(workflowId);
    if (!versions || versions.size === 0) {
      return undefined;
    }
    const sorted = [...versions].sort((a, b) => compareWorkflowSemver(b, a));
    const latestApproved = sorted
      .map((v) => this.definitionsByVersion.get(`${workflowId}@${v}`)!)
      .find((d) => d.status === "approved");
    const chosen = latestApproved ?? this.definitionsByVersion.get(`${workflowId}@${sorted[0]!}`)!;
    return deepFreezeValue(clonePlainSafe(chosen) as ValidatedWorkflowDefinition<unknown>);
  }

  listVersions(workflowId: string): readonly ValidatedWorkflowDefinition<unknown>[] {
    const versions = this.versionsByWorkflowId.get(workflowId);
    if (!versions) {
      return [];
    }
    return [...versions]
      .sort((a, b) => compareWorkflowSemver(a, b))
      .map((v) => deepFreezeValue(clonePlainSafe(this.definitionsByVersion.get(`${workflowId}@${v}`)!) as ValidatedWorkflowDefinition<unknown>));
  }
}
