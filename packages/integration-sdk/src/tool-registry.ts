import crypto from "node:crypto";
import {
  FORBIDDEN_REQUEST_SECURITY_FIELDS,
  type ExtensionLifecycleStatus,
  type Identifier,
  type RiskLevel,
  type ToolApprovalPolicy,
  type ToolDefinition,
  type ToolIdempotencyMode,
  type ToolRegistryPort,
  type ToolSideEffectClass,
} from "@niop/core-contracts";

export const MAX_TOOL_SCHEMA_DEPTH = 32;
export const MAX_TOOL_PAYLOAD_NODES = 5_000;
export const MAX_TOOL_PAYLOAD_BYTES = 262_144;
export const MAX_TOOL_TIMEOUT_MS = 300_000;

const VALID_RISK_LEVELS: ReadonlySet<RiskLevel> = new Set([
  "read",
  "reversible_write",
  "high_impact",
]);

const VALID_SIDE_EFFECT_CLASSES: ReadonlySet<ToolSideEffectClass> = new Set([
  "none",
  "reversible",
  "irreversible",
]);

const VALID_IDEMPOTENCY_MODES: ReadonlySet<ToolIdempotencyMode> = new Set([
  "none",
  "key_required",
  "reconciled",
]);

const VALID_LIFECYCLE_STATUSES: ReadonlySet<ExtensionLifecycleStatus> = new Set([
  "draft",
  "pending_review",
  "approved",
  "enabled",
  "suspended",
  "deprecated",
]);

const EXTRA_FORBIDDEN_TOOL_SECURITY_CLAIMS: ReadonlySet<string> = new Set([
  ...FORBIDDEN_REQUEST_SECURITY_FIELDS,
  "authorized",
  "bypassBroker",
  "bypassAuthorization",
  "grantPermissions",
  "rolesOverride",
  "allowSelfApproval",
  "approverId",
]);

const RAW_SECRET_PATTERNS: readonly RegExp[] = [
  /^bearer\s+[A-Za-z0-9._-]{8,}$/i,
  /^basic\s+[A-Za-z0-9+/=]{8,}$/i,
  /\bsk-[a-z0-9_-]{12,}\b/i,
  /\bxox[baprs]-[a-z0-9-]{8,}\b/i,
  /\bgh[pousr]_[a-z0-9_]{12,}\b/i,
  /\bakia[0-9a-z]{12,}\b/i,
];

export type ToolValidationErrorCode =
  | "validation_failed"
  | "duplicate_tool_version"
  | "tool_not_found"
  | "invalid_high_impact_policy"
  | "schema_not_found"
  | "payload_too_large"
  | "forbidden_security_claim"
  | "secret_exposure_forbidden"
  | "illegal_lifecycle_transition";

export class ToolValidationError extends Error {
  readonly code: ToolValidationErrorCode;
  readonly reason: string;

  constructor(code: ToolValidationErrorCode, reason: string) {
    super(`${code}:${reason}`);
    this.name = "ToolValidationError";
    this.code = code;
    this.reason = reason;
  }
}

export interface ParsedToolSemver {
  readonly major: bigint;
  readonly minor: bigint;
  readonly patch: bigint;
  readonly prerelease: readonly (bigint | string)[];
}

const NUMERIC_IDENT_RE = /^(0|[1-9][0-9]*)$/;
const PRERELEASE_IDENT_RE = /^[0-9A-Za-z-]+$/;

export function parseToolSemver(version: string): ParsedToolSemver {
  if (typeof version !== "string" || version !== version.trim() || !version) {
    throw new ToolValidationError("validation_failed", "invalid_tool_version");
  }
  const [withoutBuild, buildPart, ...extraPlus] = version.split("+");
  if (extraPlus.length > 0 || (buildPart !== undefined && !/^[0-9A-Za-z.-]+$/.test(buildPart))) {
    throw new ToolValidationError("validation_failed", "invalid_tool_version");
  }
  const hyphenIdx = withoutBuild!.indexOf("-");
  const core = hyphenIdx === -1 ? withoutBuild! : withoutBuild!.slice(0, hyphenIdx);
  const preRaw = hyphenIdx === -1 ? undefined : withoutBuild!.slice(hyphenIdx + 1);
  const parts = core.split(".");
  if (parts.length !== 3 || parts.some((p) => !NUMERIC_IDENT_RE.test(p))) {
    throw new ToolValidationError("validation_failed", "invalid_tool_version");
  }
  const prerelease: (bigint | string)[] = [];
  if (preRaw !== undefined) {
    if (!preRaw) {
      throw new ToolValidationError("validation_failed", "invalid_tool_version");
    }
    for (const ident of preRaw.split(".")) {
      if (!PRERELEASE_IDENT_RE.test(ident)) {
        throw new ToolValidationError("validation_failed", "invalid_tool_version");
      }
      if (/^[0-9]+$/.test(ident)) {
        if (!NUMERIC_IDENT_RE.test(ident)) {
          throw new ToolValidationError("validation_failed", "invalid_tool_version");
        }
        prerelease.push(BigInt(ident));
      } else {
        prerelease.push(ident);
      }
    }
  }
  return {
    major: BigInt(parts[0]!),
    minor: BigInt(parts[1]!),
    patch: BigInt(parts[2]!),
    prerelease,
  };
}

export function compareToolSemver(a: string, b: string): number {
  const pa = parseToolSemver(a);
  const pb = parseToolSemver(b);
  if (pa.major !== pb.major) return pa.major < pb.major ? -1 : 1;
  if (pa.minor !== pb.minor) return pa.minor < pb.minor ? -1 : 1;
  if (pa.patch !== pb.patch) return pa.patch < pb.patch ? -1 : 1;
  const aPre = pa.prerelease;
  const bPre = pb.prerelease;
  if (aPre.length === 0 && bPre.length === 0) return 0;
  if (aPre.length === 0) return 1;
  if (bPre.length === 0) return -1;
  const len = Math.min(aPre.length, bPre.length);
  for (let i = 0; i < len; i++) {
    const ai = aPre[i]!;
    const bi = bPre[i]!;
    if (typeof ai === "bigint" && typeof bi === "bigint") {
      if (ai !== bi) return ai < bi ? -1 : 1;
    } else if (typeof ai === "bigint") {
      return -1;
    } else if (typeof bi === "bigint") {
      return 1;
    } else if (ai !== bi) {
      return ai < bi ? -1 : 1;
    }
  }
  if (aPre.length === bPre.length) return 0;
  return aPre.length < bPre.length ? -1 : 1;
}

export function isValidCanonicalToolId(value: unknown, maxLen = 128): value is string {
  return (
    typeof value === "string" &&
    value.length > 0 &&
    value.length <= maxLen &&
    value === value.trim() &&
    /^[A-Za-z0-9][A-Za-z0-9._:-]*$/.test(value)
  );
}

function isNonBlankSafeString(value: unknown, maxLen = 256): value is string {
  return (
    typeof value === "string" &&
    value.trim().length > 0 &&
    value.length <= maxLen &&
    !/[\r\n\0]/.test(value)
  );
}

export interface SafeRecordInspection {
  readonly ok: boolean;
  readonly reason?: string;
  readonly values?: Record<string, unknown>;
}

/**
 * Safely reads own enumerable string data properties while blocking Proxies that throw
 * on traps, getter/setter accessors, Symbol keys, and non-plain class prototypes.
 */
export function inspectPlainOwnRecord(target: unknown): SafeRecordInspection {
  if (typeof target !== "object" || target === null) {
    return { ok: false, reason: "expected_plain_object" };
  }
  try {
    if (Array.isArray(target)) {
      return { ok: false, reason: "expected_plain_object" };
    }
    const proto = Object.getPrototypeOf(target);
    if (proto !== Object.prototype && proto !== null) {
      return { ok: false, reason: "unsupported_object_prototype" };
    }
    const values: Record<string, unknown> = {};
    for (const key of Reflect.ownKeys(target)) {
      if (typeof key === "symbol") {
        return { ok: false, reason: "symbol_properties_forbidden" };
      }
      if (key === "__proto__" || key === "constructor" || key === "prototype") {
        return { ok: false, reason: "forbidden_prototype_key" };
      }
      const desc = Object.getOwnPropertyDescriptor(target, key);
      if (!desc) {
        return { ok: false, reason: "uninspectable_property" };
      }
      if ("get" in desc || "set" in desc || !("value" in desc)) {
        return { ok: false, reason: "accessor_properties_forbidden" };
      }
      if (desc.enumerable) {
        values[key] = desc.value;
      }
    }
    return { ok: true, values };
  } catch {
    return { ok: false, reason: "uninspectable_payload" };
  }
}

export function clonePlainSafeToolValue(
  value: unknown,
  options: {
    readonly rejectSecurityClaims?: boolean;
    readonly rejectSecrets?: boolean;
  } = {},
  state: { nodes: number; seen: Set<object> } = { nodes: 0, seen: new Set<object>() },
  depth = 0
): unknown {
  if (depth > MAX_TOOL_SCHEMA_DEPTH) {
    throw new ToolValidationError("validation_failed", "payload_max_depth_exceeded");
  }
  state.nodes += 1;
  if (state.nodes > MAX_TOOL_PAYLOAD_NODES) {
    throw new ToolValidationError("validation_failed", "payload_complexity_exceeded");
  }

  if (value === null || value === undefined || typeof value === "boolean") {
    return value;
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      throw new ToolValidationError("validation_failed", "non_finite_number_forbidden");
    }
    return value;
  }
  if (typeof value === "string") {
    if (options.rejectSecrets && RAW_SECRET_PATTERNS.some((p) => p.test(value.trim()))) {
      throw new ToolValidationError("secret_exposure_forbidden", "raw_secret_detected_in_payload");
    }
    return value;
  }
  if (typeof value !== "object") {
    throw new ToolValidationError("validation_failed", "unsupported_value_type");
  }
  if (state.seen.has(value)) {
    throw new ToolValidationError("validation_failed", "cyclic_payload_forbidden");
  }
  state.seen.add(value);
  try {
    let isArr: boolean;
    try {
      isArr = Array.isArray(value);
    } catch {
      throw new ToolValidationError("validation_failed", "uninspectable_payload");
    }
    if (isArr) {
      const result: unknown[] = [];
      const arr = value as unknown[];
      for (let i = 0; i < arr.length; i++) {
        let desc: PropertyDescriptor | undefined;
        try {
          desc = Object.getOwnPropertyDescriptor(arr, String(i));
        } catch {
          throw new ToolValidationError("validation_failed", "uninspectable_payload");
        }
        if (!desc || "get" in desc || "set" in desc || !("value" in desc)) {
          throw new ToolValidationError("validation_failed", "invalid_array_element");
        }
        result.push(clonePlainSafeToolValue(desc.value, options, state, depth + 1));
      }
      return result;
    }

    const inspected = inspectPlainOwnRecord(value);
    if (!inspected.ok || !inspected.values) {
      throw new ToolValidationError("validation_failed", inspected.reason ?? "invalid_object");
    }
    const copy: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(inspected.values)) {
      if (options.rejectSecurityClaims && EXTRA_FORBIDDEN_TOOL_SECURITY_CLAIMS.has(k)) {
        throw new ToolValidationError(
          "forbidden_security_claim",
          `forbidden_security_claim:${k}`
        );
      }
      if (v !== undefined) {
        copy[k] = clonePlainSafeToolValue(v, options, state, depth + 1);
      }
    }
    return copy;
  } finally {
    state.seen.delete(value);
  }
}

export function canonicalJsonStringify(value: unknown): string {
  if (value === null) return "null";
  if (typeof value === "boolean") return value ? "true" : "false";
  if (typeof value === "number") return JSON.stringify(value);
  if (typeof value === "string") return JSON.stringify(value);
  if (Array.isArray(value)) {
    return `[${value.map((v) => (v === undefined ? "null" : canonicalJsonStringify(v))).join(",")}]`;
  }
  if (typeof value === "object") {
    const entries = Object.entries(value as Record<string, unknown>)
      .filter(([, v]) => v !== undefined)
      .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
    return `{${entries.map(([k, v]) => `${JSON.stringify(k)}:${canonicalJsonStringify(v)}`).join(",")}}`;
  }
  throw new ToolValidationError("validation_failed", "non_serializable_value");
}

export function computeSha256Hex(canonical: string): string {
  return crypto.createHash("sha256").update(canonical, "utf8").digest("hex");
}

export function deepFreezeToolValue<T>(value: T): T {
  if (value === null || typeof value !== "object") {
    return value;
  }
  if (Array.isArray(value)) {
    for (const item of value) {
      deepFreezeToolValue(item);
    }
  } else {
    for (const prop of Object.values(value as Record<string, unknown>)) {
      deepFreezeToolValue(prop);
    }
  }
  return Object.freeze(value);
}

export type ToolSchemaPrimitiveType = "string" | "number" | "integer" | "boolean" | "object" | "array";

export interface ToolFieldSchema {
  readonly type: ToolSchemaPrimitiveType;
  readonly minLength?: number;
  readonly maxLength?: number;
  readonly minimum?: number;
  readonly maximum?: number;
  readonly enum?: readonly (string | number | boolean)[];
  readonly pattern?: string;
}

export interface ToolJsonSchema {
  readonly id: string;
  readonly type: "object";
  readonly required?: readonly string[];
  readonly properties: Readonly<Record<string, ToolFieldSchema>>;
  readonly additionalProperties?: boolean;
  readonly maxBytes?: number;
}

export interface ToolJsonSchemaRegistryPort {
  register(schema: ToolJsonSchema): void;
  get(schemaId: string): ToolJsonSchema | undefined;
}

export class InMemoryToolSchemaRegistry implements ToolJsonSchemaRegistryPort {
  private readonly schemas = new Map<string, ToolJsonSchema>();

  register(schema: ToolJsonSchema): void {
    if (!isValidCanonicalToolId(schema.id) || schema.type !== "object") {
      throw new ToolValidationError("validation_failed", "invalid_schema_definition");
    }
    const existing = this.schemas.get(schema.id);
    if (existing) {
      throw new ToolValidationError("validation_failed", `duplicate_schema:${schema.id}`);
    }
    const frozenProps: Record<string, ToolFieldSchema> = {};
    for (const [k, field] of Object.entries(schema.properties)) {
      if (field.pattern !== undefined) {
        new RegExp(field.pattern);
      }
      frozenProps[k] = Object.freeze({
        ...field,
        ...(field.enum ? { enum: Object.freeze([...field.enum]) } : {}),
      });
    }
    this.schemas.set(
      schema.id,
      Object.freeze({
        id: schema.id,
        type: "object",
        ...(schema.required ? { required: Object.freeze([...schema.required]) } : {}),
        properties: Object.freeze(frozenProps),
        additionalProperties: schema.additionalProperties,
        maxBytes: schema.maxBytes,
      })
    );
  }

  get(schemaId: string): ToolJsonSchema | undefined {
    return this.schemas.get(schemaId);
  }
}

export function validateToolPayloadAgainstSchema(
  payload: unknown,
  schema: ToolJsonSchema,
  options: { readonly rejectSecurityClaims?: boolean; readonly rejectSecrets?: boolean } = {}
): Record<string, unknown> {
  const safe = clonePlainSafeToolValue(payload, options);
  if (typeof safe !== "object" || safe === null || Array.isArray(safe)) {
    throw new ToolValidationError("validation_failed", "payload_must_be_object");
  }
  const maxBytes = schema.maxBytes ?? MAX_TOOL_PAYLOAD_BYTES;
  const encodedBytes = Buffer.byteLength(canonicalJsonStringify(safe), "utf8");
  if (encodedBytes > maxBytes) {
    throw new ToolValidationError("payload_too_large", `payload_exceeds_${maxBytes}_bytes`);
  }

  const record = safe as Record<string, unknown>;
  for (const reqKey of schema.required ?? []) {
    if (!Object.prototype.hasOwnProperty.call(record, reqKey) || record[reqKey] === undefined) {
      throw new ToolValidationError("validation_failed", `missing_required_field:${reqKey}`);
    }
  }

  for (const [key, val] of Object.entries(record)) {
    const field = schema.properties[key];
    if (!field) {
      if (schema.additionalProperties === false) {
        throw new ToolValidationError("validation_failed", `unexpected_field:${key}`);
      }
      continue;
    }
    validateFieldValue(key, val, field);
  }
  return record;
}

function validateFieldValue(key: string, val: unknown, field: ToolFieldSchema): void {
  switch (field.type) {
    case "string": {
      if (typeof val !== "string") {
        throw new ToolValidationError("validation_failed", `expected_string:${key}`);
      }
      if (field.minLength !== undefined && val.length < field.minLength) {
        throw new ToolValidationError("validation_failed", `string_too_short:${key}`);
      }
      if (field.maxLength !== undefined && val.length > field.maxLength) {
        throw new ToolValidationError("validation_failed", `string_too_long:${key}`);
      }
      if (field.pattern !== undefined && !new RegExp(field.pattern).test(val)) {
        throw new ToolValidationError("validation_failed", `string_pattern_mismatch:${key}`);
      }
      break;
    }
    case "number":
    case "integer": {
      if (typeof val !== "number" || !Number.isFinite(val)) {
        throw new ToolValidationError("validation_failed", `expected_number:${key}`);
      }
      if (field.type === "integer" && !Number.isInteger(val)) {
        throw new ToolValidationError("validation_failed", `expected_integer:${key}`);
      }
      if (field.minimum !== undefined && val < field.minimum) {
        throw new ToolValidationError("validation_failed", `number_below_minimum:${key}`);
      }
      if (field.maximum !== undefined && val > field.maximum) {
        throw new ToolValidationError("validation_failed", `number_above_maximum:${key}`);
      }
      break;
    }
    case "boolean": {
      if (typeof val !== "boolean") {
        throw new ToolValidationError("validation_failed", `expected_boolean:${key}`);
      }
      break;
    }
    case "array": {
      if (!Array.isArray(val)) {
        throw new ToolValidationError("validation_failed", `expected_array:${key}`);
      }
      break;
    }
    case "object": {
      if (typeof val !== "object" || val === null || Array.isArray(val)) {
        throw new ToolValidationError("validation_failed", `expected_object:${key}`);
      }
      break;
    }
  }
  if (field.enum && !field.enum.includes(val as string | number | boolean)) {
    throw new ToolValidationError("validation_failed", `enum_mismatch:${key}`);
  }
}

export interface ValidatedToolDefinition extends ToolDefinition {
  readonly id: string;
  readonly version: string;
  readonly permission: string;
  readonly risk: RiskLevel;
  readonly requiresApproval: boolean;
  readonly sideEffectClass: ToolSideEffectClass;
  readonly idempotencyMode: ToolIdempotencyMode;
  readonly lifecycleStatus: ExtensionLifecycleStatus;
  readonly timeoutMs: number;
  readonly approvalPolicy: ToolApprovalPolicy;
}

const VALID_TOOL_LIFECYCLE_TRANSITIONS: Readonly<
  Record<ExtensionLifecycleStatus, readonly ExtensionLifecycleStatus[]>
> = Object.freeze({
  draft: ["pending_review", "approved", "deprecated"],
  pending_review: ["approved", "draft", "deprecated"],
  approved: ["enabled", "suspended", "deprecated"],
  enabled: ["suspended", "deprecated"],
  suspended: ["enabled", "deprecated"],
  deprecated: [],
});

export function validateAndNormalizeToolDefinition(tool: ToolDefinition): ValidatedToolDefinition {
  const inspected = inspectPlainOwnRecord(tool);
  if (!inspected.ok) {
    throw new ToolValidationError("validation_failed", inspected.reason ?? "invalid_tool_definition");
  }
  if (!isValidCanonicalToolId(tool.id)) {
    throw new ToolValidationError("validation_failed", "invalid_tool_id");
  }
  parseToolSemver(tool.version);

  if (!isNonBlankSafeString(tool.permission, 128)) {
    throw new ToolValidationError("validation_failed", "invalid_tool_permission");
  }
  if (!VALID_RISK_LEVELS.has(tool.risk)) {
    throw new ToolValidationError("validation_failed", "invalid_tool_risk");
  }

  const sideEffectClass: ToolSideEffectClass =
    tool.sideEffectClass ??
    (tool.risk === "read" ? "none" : tool.risk === "reversible_write" ? "reversible" : "irreversible");
  if (!VALID_SIDE_EFFECT_CLASSES.has(sideEffectClass)) {
    throw new ToolValidationError("validation_failed", "invalid_side_effect_class");
  }
  if (tool.risk === "read" && sideEffectClass !== "none") {
    throw new ToolValidationError("validation_failed", "read_tool_cannot_declare_side_effects");
  }

  const highImpactOrIrreversible = tool.risk === "high_impact" || sideEffectClass === "irreversible";
  if (highImpactOrIrreversible && tool.requiresApproval === false) {
    throw new ToolValidationError(
      "invalid_high_impact_policy",
      "high_impact_tool_must_require_approval"
    );
  }
  if (tool.approvalPolicy && highImpactOrIrreversible && tool.approvalPolicy.required === false) {
    throw new ToolValidationError(
      "invalid_high_impact_policy",
      "high_impact_approval_policy_cannot_disable_approval"
    );
  }
  if (tool.approvalPolicy && tool.approvalPolicy.required !== tool.requiresApproval) {
    throw new ToolValidationError(
      "invalid_high_impact_policy",
      "requires_approval_policy_mismatch"
    );
  }

  const effectiveRequiresApproval = highImpactOrIrreversible || tool.requiresApproval === true;
  const approvalPolicy: ToolApprovalPolicy = Object.freeze({
    required: effectiveRequiresApproval,
    allowSelfApproval: tool.approvalPolicy?.allowSelfApproval === true,
    ...(tool.approvalPolicy?.approverRoles !== undefined
      ? { approverRoles: Object.freeze([...tool.approvalPolicy.approverRoles]) }
      : {}),
    ...(tool.approvalPolicy?.maxApprovalAgeSeconds !== undefined
      ? { maxApprovalAgeSeconds: tool.approvalPolicy.maxApprovalAgeSeconds }
      : {}),
  });
  if (
    approvalPolicy.maxApprovalAgeSeconds !== undefined &&
    (!Number.isFinite(approvalPolicy.maxApprovalAgeSeconds) || approvalPolicy.maxApprovalAgeSeconds <= 0)
  ) {
    throw new ToolValidationError("validation_failed", "invalid_max_approval_age_seconds");
  }

  const idempotencyMode: ToolIdempotencyMode =
    tool.idempotencyMode ?? (sideEffectClass === "none" ? "none" : "key_required");
  if (!VALID_IDEMPOTENCY_MODES.has(idempotencyMode)) {
    throw new ToolValidationError("validation_failed", "invalid_idempotency_mode");
  }

  const lifecycleStatus: ExtensionLifecycleStatus = tool.lifecycleStatus ?? "enabled";
  if (!VALID_LIFECYCLE_STATUSES.has(lifecycleStatus)) {
    throw new ToolValidationError("validation_failed", "invalid_lifecycle_status");
  }

  const timeoutMs = tool.timeoutMs ?? 15_000;
  if (!Number.isFinite(timeoutMs) || timeoutMs <= 0 || timeoutMs > MAX_TOOL_TIMEOUT_MS) {
    throw new ToolValidationError("validation_failed", "invalid_tool_timeout");
  }

  if (tool.inputSchemaRef !== undefined && !isValidCanonicalToolId(tool.inputSchemaRef)) {
    throw new ToolValidationError("validation_failed", "invalid_input_schema_ref");
  }
  if (tool.outputSchemaRef !== undefined && !isValidCanonicalToolId(tool.outputSchemaRef)) {
    throw new ToolValidationError("validation_failed", "invalid_output_schema_ref");
  }
  if (tool.requiredCapability !== undefined && !isNonBlankSafeString(tool.requiredCapability, 128)) {
    throw new ToolValidationError("validation_failed", "invalid_required_capability");
  }
  if (tool.adapterRef !== undefined && !isValidCanonicalToolId(tool.adapterRef)) {
    throw new ToolValidationError("validation_failed", "invalid_adapter_ref");
  }

  return deepFreezeToolValue({
    id: tool.id,
    version: tool.version,
    permission: tool.permission.trim(),
    risk: tool.risk,
    requiresApproval: effectiveRequiresApproval,
    ...(tool.inputSchemaRef !== undefined ? { inputSchemaRef: tool.inputSchemaRef } : {}),
    ...(tool.outputSchemaRef !== undefined ? { outputSchemaRef: tool.outputSchemaRef } : {}),
    ...(tool.requiredCapability !== undefined ? { requiredCapability: tool.requiredCapability.trim() } : {}),
    sideEffectClass,
    approvalPolicy,
    timeoutMs: Math.trunc(timeoutMs),
    idempotencyMode,
    ...(tool.adapterRef !== undefined ? { adapterRef: tool.adapterRef } : {}),
    lifecycleStatus,
  });
}

export interface ToolRegistryExtendedPort extends ToolRegistryPort {
  get(toolId: string, version?: string): ValidatedToolDefinition | undefined;
  listVersions(toolId: string): readonly ValidatedToolDefinition[];
  transitionLifecycle(
    toolId: string,
    version: string,
    nextStatus: ExtensionLifecycleStatus
  ): ValidatedToolDefinition;
}

/**
 * In-memory versioned tool registry implementing `ToolRegistryPort` (ADR-008 Option A).
 * Published tool definitions are immutable per `(id, version)`; lifecycle transitions
 * move explicit versions cleanly between draft, approved, enabled, suspended, and deprecated.
 */
export class InMemoryToolRegistry implements ToolRegistryExtendedPort {
  private readonly versionsByTool = new Map<string, Map<string, ValidatedToolDefinition>>();

  register(tool: ToolDefinition): void {
    const normalized = validateAndNormalizeToolDefinition(tool);
    let versions = this.versionsByTool.get(normalized.id);
    if (!versions) {
      versions = new Map<string, ValidatedToolDefinition>();
      this.versionsByTool.set(normalized.id, versions);
    }
    if (versions.has(normalized.version)) {
      throw new ToolValidationError(
        "duplicate_tool_version",
        `duplicate_tool_version:${normalized.id}@${normalized.version}`
      );
    }
    versions.set(normalized.version, normalized);
  }

  get(toolId: string, version?: string): ValidatedToolDefinition | undefined {
    const versions = this.versionsByTool.get(toolId);
    if (!versions || versions.size === 0) {
      return undefined;
    }
    if (version !== undefined) {
      return versions.get(version);
    }
    const sorted = this.listVersions(toolId);
    const active = sorted.find(
      (v) => v.lifecycleStatus === "enabled" || v.lifecycleStatus === "approved"
    );
    return active ?? sorted[0];
  }

  listVersions(toolId: string): readonly ValidatedToolDefinition[] {
    const versions = this.versionsByTool.get(toolId);
    if (!versions) {
      return Object.freeze([]);
    }
    return Object.freeze(
      [...versions.values()].sort((a, b) => compareToolSemver(b.version, a.version))
    );
  }

  transitionLifecycle(
    toolId: string,
    version: string,
    nextStatus: ExtensionLifecycleStatus
  ): ValidatedToolDefinition {
    const versions = this.versionsByTool.get(toolId);
    const existing = versions?.get(version);
    if (!existing || !versions) {
      throw new ToolValidationError("tool_not_found", `tool_not_found:${toolId}@${version}`);
    }
    const allowedNext = VALID_TOOL_LIFECYCLE_TRANSITIONS[existing.lifecycleStatus] ?? [];
    if (!allowedNext.includes(nextStatus)) {
      throw new ToolValidationError(
        "illegal_lifecycle_transition",
        `${existing.lifecycleStatus}_to_${nextStatus}`
      );
    }
    const updated: ValidatedToolDefinition = deepFreezeToolValue({
      ...existing,
      lifecycleStatus: nextStatus,
    });
    versions.set(version, updated);
    return updated;
  }
}

export function extractResourceTypeFromToolOrInput(
  tool: Pick<ToolDefinition, "id" | "requiredCapability">,
  explicitResourceType?: Identifier
): string {
  if (explicitResourceType && explicitResourceType.trim()) {
    return explicitResourceType.trim();
  }
  if (tool.requiredCapability && tool.requiredCapability.trim()) {
    return `capability:${tool.requiredCapability.trim()}`;
  }
  return `tool:${tool.id}`;
}
